/* Bottleneck Bandwidth and RTT (BBR) congestion control.
 *
 * Simplified BBR v1 port for Linux 4.4 (no rate_sample / cong_control
 * plumbing). Delivery-rate samples are approximated from cwnd and the RTT
 * sample delivered through the 4.4 pkts_acked hook. State machine, pacing and
 * cwnd gains follow BBR v1.
 *
 * Based on the BBR algorithm by Neal Cardwell, Yuchung Cheng,
 * C. Stephen Gunn, Soheil Hassas Yeganeh and Van Jacobson.
 */
#include <linux/module.h>
#include <linux/random.h>
#include <net/tcp.h>

/* Scale factor for delivery-rate estimates (pkts/uSec << BW_SCALE). */
#define BW_SCALE	24
#define BW_UNIT		(1 << BW_SCALE)

#define BBR_SCALE	8
#define BBR_UNIT	(1 << BBR_SCALE)

enum bbr_mode {
	BBR_STARTUP,
	BBR_DRAIN,
	BBR_PROBE_BW,
	BBR_PROBE_RTT,
};

/* Compact rolling-max filter: keeps only the best value and its age.
 * Linux 4.4 has <linux/win_minmax.h> absent and ICSK_CA_PRIV_SIZE == 64,
 * so a full 3-sample minmax plus unused LT fields will not fit. */
struct bbr_maxbw {
	u32 v;
	u32 t;
};

static inline u32 bbr_maxbw_get(const struct bbr_maxbw *m)
{
	return m->v;
}

static inline void bbr_maxbw_reset(struct bbr_maxbw *m, u32 t, u32 meas)
{
	m->v = meas;
	m->t = t;
}

static inline u32 bbr_maxbw_running(struct bbr_maxbw *m, u32 win, u32 t, u32 meas)
{
	if (meas >= m->v || (s32)(t - m->t) > (s32)win) {
		m->v = meas;
		m->t = t;
	}
	return m->v;
}

struct bbr {
	u32	min_rtt_us;
	u32	min_rtt_stamp;
	u32	probe_rtt_done_stamp;
	struct bbr_maxbw bw;
	u32	rtt_cnt;
	u32	next_rtt_delivered;
	u64	cycle_mstamp;
	u32	mode:3,
		prev_ca_state:3,
		packet_conservation:1,
		restore_cwnd:1,
		round_start:1,
		idle_restart:1,
		probe_rtt_round_done:1,
		unused:17;
	u32	pacing_gain:10,
		cwnd_gain:10,
		full_bw_reached:1,
		full_bw_cnt:2,
		cycle_idx:3,
		has_seen_rtt:1,
		unused_b:5;
	u32	prior_cwnd;
	u32	full_bw;
};

#define CYCLE_LEN	8

static const int bbr_bw_rtts = CYCLE_LEN + 2;
static const u32 bbr_min_rtt_win_sec = 10;
static const u32 bbr_probe_rtt_mode_ms = 200;

static const int bbr_high_gain  = BBR_UNIT * 2885 / 1000 + 1;
static const int bbr_drain_gain = BBR_UNIT * 1000 / 2885;
static const int bbr_cwnd_gain  = BBR_UNIT * 2;
static const int bbr_pacing_gain[] = {
	BBR_UNIT * 5 / 4,
	BBR_UNIT * 3 / 4,
	BBR_UNIT, BBR_UNIT, BBR_UNIT,
	BBR_UNIT, BBR_UNIT, BBR_UNIT
};
static const u32 bbr_cycle_rand = 7;

static bool bbr_full_bw_reached(const struct sock *sk)
{
	const struct bbr *bbr = inet_csk_ca(sk);

	return bbr->full_bw_reached;
}

static u32 bbr_bw(const struct sock *sk)
{
	struct bbr *bbr = inet_csk_ca(sk);

	return bbr_maxbw_get(&bbr->bw);
}

static u64 bbr_rate_bytes_per_sec(struct sock *sk, u64 rate, int gain)
{
	rate *= tcp_mss_to_mtu(sk, tcp_sk(sk)->mss_cache);
	rate *= gain;
	rate >>= BBR_SCALE;
	rate *= USEC_PER_SEC;
	return rate >> BW_SCALE;
}

static u32 bbr_bw_to_pacing_rate(struct sock *sk, u32 bw, int gain)
{
	u64 rate = bbr_rate_bytes_per_sec(sk, bw, gain);

	return min_t(u64, rate, sk->sk_max_pacing_rate);
}

static void bbr_init_pacing_rate_from_rtt(struct sock *sk)
{
	struct tcp_sock *tp = tcp_sk(sk);
	struct bbr *bbr = inet_csk_ca(sk);
	u64 bw;
	u32 rtt_us;

	if (tp->srtt_us) {
		rtt_us = max(tp->srtt_us >> 3, 1U);
		bbr->has_seen_rtt = 1;
	} else {
		rtt_us = USEC_PER_MSEC;
	}
	bw = (u64)tp->snd_cwnd * BW_UNIT;
	do_div(bw, rtt_us);
	sk->sk_pacing_rate = bbr_bw_to_pacing_rate(sk, bw, bbr_high_gain);
}

static void bbr_set_pacing_rate(struct sock *sk, u32 bw, int gain)
{
	struct tcp_sock *tp = tcp_sk(sk);
	struct bbr *bbr = inet_csk_ca(sk);
	u32 rate = bbr_bw_to_pacing_rate(sk, bw, gain);

	if (unlikely(!bbr->has_seen_rtt && tp->srtt_us))
		bbr_init_pacing_rate_from_rtt(sk);
	if (bbr_full_bw_reached(sk) || rate > sk->sk_pacing_rate)
		sk->sk_pacing_rate = rate;
}

static void bbr_save_cwnd(struct sock *sk)
{
	struct tcp_sock *tp = tcp_sk(sk);
	struct bbr *bbr = inet_csk_ca(sk);

	if (bbr->prev_ca_state < TCP_CA_Recovery && bbr->mode != BBR_PROBE_RTT)
		bbr->prior_cwnd = tp->snd_cwnd;
	else
		bbr->prior_cwnd = max(bbr->prior_cwnd, tp->snd_cwnd);
}

static void bbr_cwnd_event(struct sock *sk, enum tcp_ca_event event)
{
	struct tcp_sock *tp = tcp_sk(sk);
	struct bbr *bbr = inet_csk_ca(sk);

	if (event == CA_EVENT_TX_START && tp->packets_out == 0) {
		bbr->idle_restart = 1;
		if (bbr->mode == BBR_PROBE_BW)
			bbr_set_pacing_rate(sk, bbr_bw(sk), BBR_UNIT);
	}
}

static u32 bbr_target_cwnd(struct sock *sk, u32 bw, int gain)
{
	struct bbr *bbr = inet_csk_ca(sk);
	u32 cwnd;
	u64 w;

	if (unlikely(bbr->min_rtt_us == ~0U))
		return TCP_INIT_CWND;

	w = (u64)bw * bbr->min_rtt_us;
	cwnd = (u32)((w * gain) >> (BW_SCALE + BBR_SCALE));
	cwnd += 2;	/* allowance for compressed ACKs / ACK aggregation */
	if (bbr->mode == BBR_PROBE_RTT && gain == BBR_UNIT)
		cwnd = min_t(u32, cwnd, 4);
	return cwnd;
}

static bool bbr_is_next_cycle_phase(struct sock *sk)
{
	struct tcp_sock *tp = tcp_sk(sk);
	struct bbr *bbr = inet_csk_ca(sk);
	bool is_full_length = (tcp_time_stamp - bbr->cycle_mstamp) >
				bbr->min_rtt_us / (USEC_PER_SEC / HZ);
	u32 inflight;

	if (bbr->pacing_gain == BBR_UNIT)
		return is_full_length;

	inflight = tcp_packets_in_flight(tp);
	if (bbr->pacing_gain > BBR_UNIT)
		return is_full_length &&
			(inflight >= bbr_target_cwnd(sk, bbr_bw(sk), bbr->pacing_gain));
	return is_full_length || inflight <= bbr_target_cwnd(sk, bbr_bw(sk), BBR_UNIT);
}

static void bbr_advance_cycle_phase(struct sock *sk)
{
	struct bbr *bbr = inet_csk_ca(sk);

	bbr->cycle_idx = (bbr->cycle_idx + 1) & (CYCLE_LEN - 1);
	bbr->cycle_mstamp = tcp_time_stamp;
	bbr->pacing_gain = bbr_pacing_gain[bbr->cycle_idx];
}

static void bbr_update_cycle_phase(struct sock *sk)
{
	struct bbr *bbr = inet_csk_ca(sk);

	if (bbr->mode == BBR_PROBE_BW && bbr_is_next_cycle_phase(sk))
		bbr_advance_cycle_phase(sk);
}

static void bbr_reset_startup_mode(struct sock *sk)
{
	struct bbr *bbr = inet_csk_ca(sk);

	bbr->mode = BBR_STARTUP;
	bbr->pacing_gain = bbr_high_gain;
	bbr->cwnd_gain = bbr_high_gain;
}

static void bbr_reset_probe_bw_mode(struct sock *sk)
{
	struct bbr *bbr = inet_csk_ca(sk);

	bbr->mode = BBR_PROBE_BW;
	bbr->pacing_gain = BBR_UNIT;
	bbr->cwnd_gain = bbr_cwnd_gain;
	bbr->cycle_idx = CYCLE_LEN - 1 - (prandom_u32() % bbr_cycle_rand);
	bbr_advance_cycle_phase(sk);
}

static void bbr_reset_mode(struct sock *sk)
{
	if (!bbr_full_bw_reached(sk))
		bbr_reset_startup_mode(sk);
	else
		bbr_reset_probe_bw_mode(sk);
}

static void bbr_update_bw(struct sock *sk, u32 bw)
{
	struct bbr *bbr = inet_csk_ca(sk);

	if (bbr->round_start)
		bbr_maxbw_running(&bbr->bw, bbr_bw_rtts, bbr->rtt_cnt, bw);
}

static void bbr_check_full_bw_reached(struct sock *sk, u32 bw)
{
	struct bbr *bbr = inet_csk_ca(sk);
	u32 bw_thresh;

	if (bbr_full_bw_reached(sk) || !bbr->round_start)
		return;
	bw_thresh = (u64)bbr->full_bw * BBR_UNIT * 5 / 4 >> BBR_SCALE;
	if (bw >= bw_thresh) {
		bbr->full_bw = bw;
		bbr->full_bw_cnt = 0;
		return;
	}
	++bbr->full_bw_cnt;
	bbr->full_bw_reached = bbr->full_bw_cnt >= 3;
}

static void bbr_check_drain(struct sock *sk)
{
	struct bbr *bbr = inet_csk_ca(sk);
	struct tcp_sock *tp = tcp_sk(sk);

	if (bbr->mode == BBR_STARTUP && bbr_full_bw_reached(sk)) {
		bbr->mode = BBR_DRAIN;
		bbr->pacing_gain = bbr_drain_gain;
		bbr->cwnd_gain = bbr_high_gain;
	}
	if (bbr->mode == BBR_DRAIN &&
	    tcp_packets_in_flight(tp) <= bbr_target_cwnd(sk, bbr_bw(sk), BBR_UNIT))
		bbr_reset_probe_bw_mode(sk);
}

static void bbr_update_min_rtt(struct sock *sk, s32 rtt_us)
{
	struct tcp_sock *tp = tcp_sk(sk);
	struct bbr *bbr = inet_csk_ca(sk);
	bool filter_expired;

	filter_expired = after(tcp_time_stamp,
			       bbr->min_rtt_stamp + bbr_min_rtt_win_sec * HZ);
	if (rtt_us > 0 && (rtt_us <= (s32)bbr->min_rtt_us || filter_expired)) {
		bbr->min_rtt_us = rtt_us;
		bbr->min_rtt_stamp = tcp_time_stamp;
	}

	if (bbr_probe_rtt_mode_ms > 0 && filter_expired &&
	    !bbr->idle_restart && bbr->mode != BBR_PROBE_RTT) {
		bbr->mode = BBR_PROBE_RTT;
		bbr->pacing_gain = BBR_UNIT;
		bbr->cwnd_gain = BBR_UNIT;
		bbr_save_cwnd(sk);
		bbr->probe_rtt_done_stamp = 0;
	}

	if (bbr->mode == BBR_PROBE_RTT) {
		if (!bbr->probe_rtt_done_stamp && tcp_packets_in_flight(tp) <= 4) {
			bbr->probe_rtt_done_stamp = tcp_time_stamp +
				msecs_to_jiffies(bbr_probe_rtt_mode_ms);
			bbr->probe_rtt_round_done = 0;
			bbr->next_rtt_delivered = tp->snd_una;
		} else if (bbr->probe_rtt_done_stamp) {
			if (bbr->round_start)
				bbr->probe_rtt_round_done = 1;
			if (bbr->probe_rtt_round_done &&
			    after(tcp_time_stamp, bbr->probe_rtt_done_stamp)) {
				bbr->min_rtt_stamp = tcp_time_stamp;
				bbr->restore_cwnd = 1;
				bbr_reset_mode(sk);
			}
		}
	}
	if (rtt_us > 0)
		bbr->idle_restart = 0;
}

static void bbr_update_model(struct sock *sk, u32 bw, s32 rtt_us)
{
	bbr_update_bw(sk, bw);
	bbr_update_cycle_phase(sk);
	bbr_check_full_bw_reached(sk, bw);
	bbr_check_drain(sk);
	bbr_update_min_rtt(sk, rtt_us);
}

static void bbr_set_cwnd(struct sock *sk, u32 acked)
{
	struct tcp_sock *tp = tcp_sk(sk);
	struct bbr *bbr = inet_csk_ca(sk);
	u32 cwnd = tp->snd_cwnd, target_cwnd;

	if (!acked)
		return;

	target_cwnd = bbr_target_cwnd(sk, bbr_bw(sk), bbr->cwnd_gain);
	if (bbr_full_bw_reached(sk))
		cwnd = min(cwnd + acked, target_cwnd);
	else if (cwnd < target_cwnd || tp->snd_una == tp->snd_nxt)
		cwnd = cwnd + acked;
	cwnd = max(cwnd, 4U);

	if (bbr->mode == BBR_PROBE_RTT)
		cwnd = min(cwnd, 4U);
	else if (bbr->restore_cwnd) {
		cwnd = max(cwnd, bbr->prior_cwnd);
		bbr->restore_cwnd = 0;
	}

	if (bbr->packet_conservation) {
		cwnd = max(cwnd, tcp_packets_in_flight(tp) + acked);
		cwnd = max(cwnd, 4U);
	}

	tp->snd_cwnd = min(cwnd, tp->snd_cwnd_clamp);
}

static void bbr_main(struct sock *sk, u32 acked, s32 rtt_us, u32 bw)
{
	struct bbr *bbr = inet_csk_ca(sk);

	bbr_update_model(sk, bw, rtt_us);
	bbr_set_cwnd(sk, acked);
	bbr_set_pacing_rate(sk, bbr_bw(sk), bbr->pacing_gain);
	bbr->prev_ca_state = inet_csk(sk)->icsk_ca_state;
}

static void bbr_init(struct sock *sk)
{
	struct tcp_sock *tp = tcp_sk(sk);
	struct bbr *bbr = inet_csk_ca(sk);

	bbr->prior_cwnd = 0;
	bbr->rtt_cnt = 0;
	bbr->next_rtt_delivered = 0;
	bbr->cycle_mstamp = 0;
	bbr->cycle_idx = 0;
	bbr->restore_cwnd = 0;
	bbr->packet_conservation = 0;
	bbr->min_rtt_us = tcp_min_rtt(tp);
	bbr->min_rtt_stamp = tcp_time_stamp;

	bbr_maxbw_reset(&bbr->bw, bbr->rtt_cnt, 0);

	bbr->has_seen_rtt = 0;
	bbr_init_pacing_rate_from_rtt(sk);

	bbr->round_start = 0;
	bbr->idle_restart = 0;
	bbr->full_bw_reached = 0;
	bbr->full_bw = 0;
	bbr->full_bw_cnt = 0;

	bbr_reset_startup_mode(sk);

	tp->snd_ssthresh = TCP_INFINITE_SSTHRESH;
}

static u32 bbr_ssthresh(struct sock *sk)
{
	bbr_save_cwnd(sk);
	return TCP_INFINITE_SSTHRESH;
}

static void bbr_set_state(struct sock *sk, u8 new_state)
{
	struct bbr *bbr = inet_csk_ca(sk);

	if (new_state == TCP_CA_Loss) {
		bbr->prev_ca_state = TCP_CA_Loss;
		bbr->full_bw = 0;
		bbr->round_start = 1;
	}
	bbr->packet_conservation = (new_state >= TCP_CA_Recovery);
}

/* 4.4 hook: pkts_acked supplies the ACK count and an RTT sample. */
static void bbr_pkts_acked(struct sock *sk, u32 num_acked, s32 rtt_us)
{
	struct tcp_sock *tp = tcp_sk(sk);
	struct bbr *bbr = inet_csk_ca(sk);
	u32 bw;

	if (rtt_us > 0)
		bbr->has_seen_rtt = 1;

	bbr->rtt_cnt++;
	bbr->round_start = 0;
	if (after(tp->snd_una, bbr->next_rtt_delivered)) {
		bbr->next_rtt_delivered = tp->snd_nxt;
		bbr->rtt_cnt++;
		bbr->round_start = 1;
	}

	if (rtt_us <= 0)
		rtt_us = 1;
	bw = (u64)tp->snd_cwnd * BW_UNIT;
	do_div(bw, (u32)rtt_us);

	bbr_main(sk, num_acked, rtt_us, bw);
}

static void bbr_cong_avoid(struct sock *sk, u32 ack, u32 acked)
{
	/* All cwnd work happens in bbr_pkts_acked() on 4.4. */
	(void)sk;
	(void)ack;
	(void)acked;
}

static u32 bbr_undo_cwnd(struct sock *sk)
{
	bbr_reset_mode(sk);
	return tcp_sk(sk)->snd_cwnd;
}

static size_t bbr_get_info(struct sock *sk, u32 ext, int *attr,
			   union tcp_cc_info *info)
{
	(void)sk;
	(void)ext;
	(void)attr;
	(void)info;
	return 0;
}

static struct tcp_congestion_ops tcp_bbr_cong_ops __read_mostly = {
	.flags		= TCP_CONG_NON_RESTRICTED,
	.name		= "bbr",
	.owner		= THIS_MODULE,
	.init		= bbr_init,
	.ssthresh	= bbr_ssthresh,
	.cong_avoid	= bbr_cong_avoid,
	.set_state	= bbr_set_state,
	.undo_cwnd	= bbr_undo_cwnd,
	.cwnd_event	= bbr_cwnd_event,
	.pkts_acked	= bbr_pkts_acked,
	.get_info	= bbr_get_info,
};

static int __init bbr_register(void)
{
	BUILD_BUG_ON(sizeof(struct bbr) > ICSK_CA_PRIV_SIZE);
	return tcp_register_congestion_control(&tcp_bbr_cong_ops);
}

static void __exit bbr_unregister(void)
{
	tcp_unregister_congestion_control(&tcp_bbr_cong_ops);
}

module_init(bbr_register);
module_exit(bbr_unregister);

MODULE_AUTHOR("Van Jacobson <vanj@google.com>");
MODULE_AUTHOR("Neal Cardwell <ncardwell@google.com>");
MODULE_AUTHOR("Yuchung Cheng <ycheng@google.com>");
MODULE_LICENSE("Dual BSD/GPL");
MODULE_DESCRIPTION("TCP BBR (Bottleneck Bandwidth and RTT) - 4.4 port");
