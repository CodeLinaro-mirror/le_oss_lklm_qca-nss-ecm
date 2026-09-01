/*
 **************************************************************************
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 * SPDX-License-Identifier: ISC
 **************************************************************************
 */

#include <linux/version.h>
#include <linux/types.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/module.h>
#include <linux/skbuff.h>
#include <linux/icmp.h>
#include <linux/debugfs.h>
#include <linux/sysctl.h>
#include <linux/kthread.h>
#include <linux/pkt_sched.h>
#include <linux/string.h>
#include <net/ip6_route.h>
#include <net/ip6_fib.h>
#include <net/addrconf.h>
#include <net/ipv6.h>
#include <net/tcp.h>
#include <asm/uaccess.h>	/* for put_user */
#include <net/ipv6.h>
#include <linux/inet.h>
#include <linux/in6.h>
#include <linux/udp.h>
#include <linux/tcp.h>
#include <linux/ppp_defs.h>
#include <linux/mroute6.h>
#include <linux/vmalloc.h>

#include <linux/inetdevice.h>
#include <linux/if_arp.h>
#include <linux/netfilter_ipv6.h>
#include <linux/netfilter_bridge.h>
#include <linux/if_bridge.h>
#include <net/arp.h>
#include <net/netfilter/nf_conntrack.h>
#include <net/netfilter/nf_conntrack_acct.h>
#include <net/netfilter/nf_conntrack_helper.h>
#include <net/netfilter/nf_conntrack_l4proto.h>
#include <linux/netfilter/nf_conntrack_tcp.h>
#include <linux/netfilter/nf_conntrack_zones_common.h>
#include <net/netfilter/nf_conntrack_core.h>
#include <net/netfilter/nf_conntrack_timeout.h>
#include <net/netfilter/ipv6/nf_conntrack_ipv6.h>
#include <net/netfilter/ipv6/nf_defrag_ipv6.h>
#ifdef ECM_INTERFACE_VLAN_ENABLE
#include <linux/if_vlan.h>
#endif

/*
 * Debug output levels
 * 0 = OFF
 * 1 = ASSERTS / ERRORS
 * 2 = 1 + WARN
 * 3 = 2 + INFO
 * 4 = 3 + TRACE
 */
#define DEBUG_LEVEL ECM_IPA_IPV6_DEBUG_LEVEL

#include <ipa_api.h>

#include "ecm_types.h"
#include "ecm_db_types.h"
#include "ecm_state.h"
#include "ecm_tracker.h"
#include "ecm_classifier.h"
#include "ecm_front_end_types.h"
#include "ecm_tracker_datagram.h"
#include "ecm_tracker_udp.h"
#include "ecm_tracker_tcp.h"
#include "ecm_db.h"
#ifdef ECM_CLASSIFIER_NL_ENABLE
#include "ecm_classifier_nl.h"
#endif
#include "ecm_interface.h"
#include "ecm_ipa_common.h"
#include "ecm_ipv6.h"
#include "ecm_ipa_ported_ipv6.h"
#include "ecm_front_end_common.h"
#include "ecm_front_end_ipv6.h"
#include "ecm_ipa_stats_v6.h"

#define ECM_IPA_IPV6_PATH "net/ecm/ecm_ipa_ipv6"	/* Default path for sysctl */

static struct ctl_table_header *ecm_ipa_ipv6_ctl_table_header;	/* Sysctl table header */

/*
 * Connection stats are synced every ECM_IPA_IPV6_STATS_SYNC_PERIOD using a
 * stats-only request. Every ECM_IPA_IPV6_STATS_TS_SYNC_PERIOD a full stats +
 * timestamp request is used instead, as the timestamp flush is costly.
 *
 * Rounds are scheduled on a fixed grid of ECM_IPA_IPV6_STATS_SYNC_PERIOD, so
 * the round duration does not add to the period. The period is 1024ms rather
 * than 1000ms as it is a multiple of the timer wheel granularity (32ms at
 * HZ=250), so a timer armed for a grid point is not rounded up past it.
 */
#define ECM_IPA_IPV6_STATS_SYNC_PERIOD msecs_to_jiffies(1024)
#define ECM_IPA_IPV6_STATS_TS_SYNC_PERIOD (20 * ECM_IPA_IPV6_STATS_SYNC_PERIOD)
#define ECM_IPA_IPV6_STATS_SYNC_UDELAY 4000	/* Delay for 4ms */
/*
 * Stats sync buffer, allocated once at init (303 IPv6 flows per request).
 * The size given to the backend excludes the message header and must fit u16.
 */
#define ECM_IPA_IPV6_STATS_SYNC_BUF_SIZE (64 * 1024)
#define ECM_IPA_IPV6_STATS_SYNC_MANY_SIZE (ECM_IPA_IPV6_STATS_SYNC_BUF_SIZE - \
	offsetof(struct ipa_ipv6_msg, msg.conn_stats_many))

int ecm_ipa_ipv6_no_action_limit_default = 1;		/* Default no-action limit. */
int ecm_ipa_ipv6_driver_fail_limit_default = 1;		/* Default driver fail limit. */
int ecm_ipa_ipv6_nack_limit_default = 1;			/* Default nack limit. */
int ecm_ipa_ipv6_accelerated_count = 0;			/* Total offloads */
int ecm_ipa_ipv6_pending_accel_count = 0;			/* Total pending offloads issued to the IPA / awaiting completion */
int ecm_ipa_ipv6_pending_decel_count = 0;			/* Total pending deceleration requests issued to the IPA / awaiting completion */

struct workqueue_struct *ecm_ipa_ipv6_workqueue;
struct workqueue_struct *ecm_ipa_ipv6_close_workqueue;
struct delayed_work ecm_ipa_ipv6_work;
struct ipa_ipv6_msg *ecm_ipa_ipv6_sync_req_msg;
static unsigned long int ecm_ipa_ipv6_round_jiffies;		/* Grid point of the current or next round */
static unsigned long int ecm_ipa_ipv6_next_ts_req_time;		/* Grid point of the next stats + timestamp round */
static unsigned long int ecm_ipa_ipv6_stats_request_success = 0;	/* Number of success stats request */
static unsigned long int ecm_ipa_ipv6_stats_request_fail = 0;		/* Number of failed stats request */
static unsigned long int ecm_ipa_ipv6_stats_request_nack = 0;		/* Number of NACK'd stats request */
static bool ecm_ipa_ipv6_ct_notifier_registered;
static unsigned long int ecm_ipa_ipv6_stats_ts_request_success = 0;	/* Number of success stats + timestamp request */

/*
 * Limiting the acceleration of connections.
 *
 * By default there is no acceleration limiting.
 * This means that when ECM has more connections (that can be accelerated) than the acceleration
 * engine will allow the ECM will continue to try to accelerate.
 * In this scenario the acceleration engine will begin removal of existing rules to make way for new ones.
 * When the accel_limit_mode is set to FIXED ECM will not permit more rules to be issued than the engine will allow.
 */
uint32_t ecm_ipa_ipv6_accel_limit_mode = ECM_FRONT_END_ACCEL_LIMIT_MODE_UNLIMITED;

/*
 * Locking of the classifier - concurrency control for file global parameters.
 * NOTE: It is safe to take this lock WHILE HOLDING a feci->lock.  The reverse is NOT SAFE.
 */
DEFINE_SPINLOCK(ecm_ipa_ipv6_lock);			/* Protect against SMP access between netfilter, events and private threaded function. */

/*
 * IPA driver linkage
 */
struct ipa_ctx_instance *ecm_ipa_ipv6_mgr = NULL;

struct ecm_ipa_ipv6_close_work {
	struct work_struct work;
	u32 serial;
};

static ecm_front_end_connection_decelerate_method_t ecm_ipa_ipv6_get_decelerate(
		struct ecm_front_end_connection_instance *feci)
{
	ecm_front_end_connection_decelerate_method_t decelerate = NULL;

	spin_lock_bh(&feci->lock);
	if (feci->accel_engine == ECM_FRONT_END_ENGINE_IPA)
		decelerate = feci->decelerate;
	spin_unlock_bh(&feci->lock);

	return decelerate;
}

static void ecm_ipa_ipv6_close_work(struct work_struct *work)
{
	struct ecm_ipa_ipv6_close_work *close_work =
		container_of(work, struct ecm_ipa_ipv6_close_work, work);
	struct ecm_db_connection_instance *ci;
	struct ecm_front_end_connection_instance *feci;
	ecm_front_end_connection_decelerate_method_t decelerate;

	ci = ecm_db_connection_serial_find_and_ref(close_work->serial);
	if (!ci)
		goto done;
	IPAFEDBG_LOW("%px: IPv6 CT close: decelerating conn serial:%u\n",
			ci, close_work->serial);

	feci = ecm_db_connection_front_end_get_and_ref(ci);
	if (feci) {
		decelerate = ecm_ipa_ipv6_get_decelerate(feci);
		if (decelerate)
			decelerate(feci);
		ecm_front_end_connection_deref(feci);
	}
	ecm_db_connection_deref(ci);

done:
	kfree(close_work);
}

static void ecm_ipa_ipv6_queue_close(struct nf_conn *ct)
{
	struct ecm_db_connection_instance *ci, *next_ci;
	struct ecm_front_end_connection_instance *feci;
	struct ecm_ipa_ipv6_close_work *close_work;

	ci = ecm_db_connection_ipv6_from_ct_get_and_ref(ct);
	if (!ci || !ecm_ipa_ipv6_close_workqueue) {
		if (ci)
			ecm_db_connection_deref(ci);
		return;
	}

	do {
		next_ci = ecm_db_connection_find_and_ref_hash_next(ci);
		feci = ecm_db_connection_front_end_get_and_ref(ci);
		if (feci && ecm_ipa_ipv6_get_decelerate(feci)) {
			spin_lock_bh(&feci->lock);
			if (feci->accel_mode == ECM_FRONT_END_ACCELERATION_MODE_ACCEL) {
				close_work = kzalloc(sizeof(*close_work), GFP_ATOMIC);
				if (close_work) {
					close_work->serial = ecm_db_connection_serial_get(ci);
					INIT_WORK(&close_work->work, ecm_ipa_ipv6_close_work);
					if (!queue_work(ecm_ipa_ipv6_close_workqueue, &close_work->work))
						kfree(close_work);
				}
			}
			spin_unlock_bh(&feci->lock);
			IPAFEDBG_LOW("%px: IPv6 CT close: IPA conn serial:%u\n",
					ci, ecm_db_connection_serial_get(ci));
		}
		if (feci)
			ecm_front_end_connection_deref(feci);
		ecm_db_connection_deref(ci);
		ci = next_ci;
	} while (ci);
}

static bool ecm_ipa_ipv6_tcp_closing(struct nf_conn *ct)
{
	bool closing;
	u8 state;

	spin_lock_bh(&ct->lock);
	state = ct->proto.tcp.state;
	switch (state) {
	case TCP_CONNTRACK_FIN_WAIT:
	case TCP_CONNTRACK_CLOSE_WAIT:
	case TCP_CONNTRACK_LAST_ACK:
	case TCP_CONNTRACK_TIME_WAIT:
	case TCP_CONNTRACK_CLOSE:
		closing = true;
		break;
	default:
		closing = false;
		break;
	}
	spin_unlock_bh(&ct->lock);

	return closing;
}

static int ecm_ipa_ipv6_conntrack_event(struct notifier_block *this,
		unsigned long events, void *ptr)
{
	struct nf_ct_event *item = ptr;
	struct nf_conn *ct = item ? item->ct : NULL;

	if (!ct || !(events & (1 << IPCT_PROTOINFO)) ||
	    nf_ct_l3num(ct) != AF_INET6 ||
	    ct->tuplehash[IP_CT_DIR_ORIGINAL].tuple.dst.protonum != IPPROTO_TCP ||
	    !ecm_ipa_ipv6_tcp_closing(ct))
		return NOTIFY_DONE;

	IPAFEDBG_LOW("%px: IPv6 TCP CT closing event\n", ct);
	ecm_ipa_ipv6_queue_close(ct);
	return NOTIFY_DONE;
}

static struct notifier_block ecm_ipa_ipv6_conntrack_notifier = {
	.notifier_call = ecm_ipa_ipv6_conntrack_event,
};

static unsigned long ecm_ipa_ipv6_accel_cmd_time_avg_samples = 0;	/* Sum of time taken for the set of accel command samples, used to compute average time for an accel command to complete */
static unsigned long ecm_ipa_ipv6_accel_cmd_time_avg_set = 1;	/* How many samples in the set */
static unsigned long ecm_ipa_ipv6_decel_cmd_time_avg_samples = 0;	/* Sum of time taken for the set of decel command samples, used to compute average time for an decel command to complete */
static unsigned long ecm_ipa_ipv6_decel_cmd_time_avg_set = 1;	/* How many samples in the set */

#ifdef CONFIG_XFRM
static int ecm_ipa_ipv6_reject_acceleration_for_ipsec;		/* Don't accelerate IPSEC traffic */
#endif

/*
 * Debugfs dentry object.
 */
static struct dentry *ecm_ipa_ipv6_dentry;

/*
 * ecm_ipa_ipv6_accel_done_time_update()
 *	Record how long the command took to complete, updating average samples
 */
void ecm_ipa_ipv6_accel_done_time_update(struct ecm_front_end_connection_instance *feci)
{
	unsigned long delta;

	/*
	 * How long did it take the command to complete?
	 */
	spin_lock_bh(&feci->lock);
	feci->stats.cmd_time_completed = jiffies;
	delta = feci->stats.cmd_time_completed - feci->stats.cmd_time_begun;
	spin_unlock_bh(&feci->lock);

	spin_lock_bh(&ecm_ipa_ipv6_lock);
	ecm_ipa_ipv6_accel_cmd_time_avg_samples += delta;
	ecm_ipa_ipv6_accel_cmd_time_avg_set++;
	spin_unlock_bh(&ecm_ipa_ipv6_lock);
}

/*
 * ecm_ipa_ipv6_decel_done_time_update()
 *	Record how long the command took to complete, updating average samples
 */
void ecm_ipa_ipv6_decel_done_time_update(struct ecm_front_end_connection_instance *feci)
{
	unsigned long delta;

	/*
	 * How long did it take the command to complete?
	 */
	spin_lock_bh(&feci->lock);
	feci->stats.cmd_time_completed = jiffies;
	delta = feci->stats.cmd_time_completed - feci->stats.cmd_time_begun;
	spin_unlock_bh(&feci->lock);

	spin_lock_bh(&ecm_ipa_ipv6_lock);
	ecm_ipa_ipv6_decel_cmd_time_avg_samples += delta;
	ecm_ipa_ipv6_decel_cmd_time_avg_set++;
	spin_unlock_bh(&ecm_ipa_ipv6_lock);
}

/*
 * ecm_ipa_ipv6_process_one_conn_sync_msg()
 *	Callback handler from the IPA.
 *
 *	stats_only is true for a stats-only sync (no timestamp). Such a sync carries
 *	no inc_ticks, so the defunct timer touch and the conntrack timeout bump are
 *	left to the stats + timestamp sync. This keeps the elapsed time applied to
 *	the conntrack timeout covering the full timestamp sync period.
 */
static void ecm_ipa_ipv6_process_one_conn_sync_msg(struct ipa_ipv6_conn_sync *sync, bool stats_only)
{
	struct nf_conntrack_tuple_hash *h;
	struct nf_conntrack_tuple tuple;
	struct nf_conn *ct;
	struct nf_conn_counter *acct;
	struct ecm_db_connection_instance *ci;
	struct ecm_front_end_connection_instance *feci;
	struct neighbour *neigh;
	struct ecm_classifier_instance *assignments[ECM_CLASSIFIER_TYPES];
	int aci_index;
	int assignment_count;
	ip_addr_t flow_ip;
	ip_addr_t return_ip_xlate;
	ip_addr_t return_ip;
	ip_addr_t from_ip;
	ip_addr_t to_ip;
	struct in6_addr group6 __attribute__((unused));
	struct in6_addr origin6 __attribute__((unused));
	struct ecm_classifier_rule_sync class_sync;
	int flow_dir;
	int return_dir;
	unsigned long int delta_jiffies;
	int elapsed;
	u32 from_rx_packet_count, to_rx_packet_count;
	u64 from_rx_byte_count, to_rx_byte_count;
	u32 from_tx_packet_count, to_tx_packet_count;
	u64 from_tx_byte_count, to_tx_byte_count;
	bool ipa_uplink_case;

	ECM_IPA_IPV6_ADDR_TO_IP_ADDR(flow_ip, sync->flow_ip);
	ECM_IPA_IPV6_ADDR_TO_IP_ADDR(return_ip, sync->return_ip);
	ECM_IPA_IPV6_ADDR_TO_IP_ADDR(return_ip_xlate, sync->return_ip_xlate);

	/*
	 * Look up ecm connection with a view to synchronising the connection, classifier and data tracker.
	 * Note that we use _xlate versions for destination - for egressing connections this would be the wan IP address,
	 * but for ingressing this would be the LAN side (non-nat'ed) address and is what we need for lookup of our connection.
	 */

	IPAFEDBG_LOW("%px: IPA Sync, lookup connection using proto:%d\n",
			sync, (int)sync->protocol);
	IPAFEDBG_LOW("%px: src_addr: %pI6:%d\n",
			sync, sync->flow_ip, ntohs(sync->flow_ident));
	IPAFEDBG_LOW("%px: dest_addr: %pI6:%d\n",
			sync, sync->return_ip_xlate, ntohs(sync->return_ident_xlate));

	ci = ecm_db_connection_serial_find_and_ref(sync->flow_rule_id);
	if (!ci) {
		IPAFEDBG_LOW("%px: IPA Sync: no connection\n", sync);
		return;
	}
	IPAFEDBG_LOW("%px: Sync conn %px\n", sync, ci);

	/*
	 * IPA sets sync->flow_ip = private_ip regardless of initiator, so it does
	 * not map to ECM FROM on DL. Fetch ECM FROM/TO once and drive direction
	 * lookup, counter swap, mcast MFC stats and neighbour refresh off them.
	 */
	ecm_db_connection_address_get(ci, ECM_DB_OBJ_DIR_FROM, from_ip);
	ecm_db_connection_address_get(ci, ECM_DB_OBJ_DIR_TO, to_ip);

	/*
	 * IPA populates sync->flow_rx/tx from the LAN side (private_ip). Downstream
	 * ECM consumers expect flow_* to be FROM-sent, which only holds when
	 * private_ip == ECM FROM (UL). For DL, swap flow<->return so all consumers
	 * see FROM/TO-oriented counts.
	 */
	ipa_uplink_case = ECM_IP_ADDR_MATCH(flow_ip, from_ip);
	if (ipa_uplink_case) {
		from_rx_packet_count = sync->flow_rx_packet_count;
		from_rx_byte_count = sync->flow_rx_byte_count;
		to_rx_packet_count = sync->return_rx_packet_count;
		to_rx_byte_count = sync->return_rx_byte_count;
		from_tx_packet_count = sync->flow_tx_packet_count;
		from_tx_byte_count = sync->flow_tx_byte_count;
		to_tx_packet_count = sync->return_tx_packet_count;
		to_tx_byte_count = sync->return_tx_byte_count;
	} else {
		from_rx_packet_count = sync->return_rx_packet_count;
		from_rx_byte_count = sync->return_rx_byte_count;
		to_rx_packet_count = sync->flow_rx_packet_count;
		to_rx_byte_count = sync->flow_rx_byte_count;
		from_tx_packet_count = sync->return_tx_packet_count;
		from_tx_byte_count = sync->return_tx_byte_count;
		to_tx_packet_count = sync->flow_tx_packet_count;
		to_tx_byte_count = sync->flow_tx_byte_count;
	}

	/*
	 * Copy the sync data to the classifier sync structure to
	 * update the classifiers' stats.
	 */
	class_sync.tx_packet_count[ECM_CONN_DIR_FLOW] = from_tx_packet_count;
	class_sync.tx_byte_count[ECM_CONN_DIR_FLOW] = from_tx_byte_count;
	class_sync.rx_packet_count[ECM_CONN_DIR_FLOW] = from_rx_packet_count;
	class_sync.rx_byte_count[ECM_CONN_DIR_FLOW] = from_rx_byte_count;
	class_sync.tx_packet_count[ECM_CONN_DIR_RETURN] = to_tx_packet_count;
	class_sync.tx_byte_count[ECM_CONN_DIR_RETURN] = to_tx_byte_count;
	class_sync.rx_packet_count[ECM_CONN_DIR_RETURN] = to_rx_packet_count;
	class_sync.rx_byte_count[ECM_CONN_DIR_RETURN] = to_rx_byte_count;
	class_sync.reason = sync->reason;

	/*
	 * Sync assigned classifiers
	 */
	assignment_count = ecm_db_connection_classifier_assignments_get_and_ref(ci, assignments);
	for (aci_index = 0; aci_index < assignment_count; ++aci_index) {
		struct ecm_classifier_instance *aci;
		aci = assignments[aci_index];
		IPAFEDBG_LOW("%px: sync to: %px, type: %d\n", ci, aci, aci->type_get(aci));
		aci->sync_to_v6(aci, &class_sync);
	}
	ecm_db_connection_assignments_release(assignment_count, assignments);

	/*
	 * Get the elapsed time since the last sync. If the return value is
	 * a negative value which means the timer is not in a valid state, just
	 * return here and do not update the defunct timer and the conntrack.
	 */
	elapsed = ecm_db_connection_elapsed_defunct_timer(ci);
	if (elapsed < 0) {
		IPAFEDBG_LOW("%px: conn serial:%u IPv6 defunct timer expired/invalid - no further sync\n",
				ci, sync->flow_rule_id);
		IPAFEDBG_LOW("%px: " ECM_IP_ADDR_OCTAL_FMT ":%d -> " ECM_IP_ADDR_OCTAL_FMT ":%d\n",
				ci,
				ECM_IP_ADDR_TO_OCTAL(flow_ip), ntohs(sync->flow_ident),
				ECM_IP_ADDR_TO_OCTAL(return_ip), ntohs(sync->return_ident));
		ecm_db_connection_deref(ci);
		return;
	}
	DEBUG_TRACE("%px: elapsed: %d\n", ci, elapsed);
	delta_jiffies = elapsed * HZ;
	/*
	 * Keep connection alive and updated
	 */
	if (!stats_only && !ecm_db_connection_defunct_timer_touch(ci)) {
		ecm_db_connection_deref(ci);
		goto sync_conntrack;
	}

	/*
	 * Get the front end instance
	 */
	feci = ecm_db_connection_front_end_get_and_ref(ci);

	if (from_tx_packet_count || to_tx_packet_count) {
		/* UL = FROM->TO, DL = TO->FROM; from_/to_ counters swapped on DL-init. */
		IPAFEDBG_LOW("%px: sync stats serial:%u %pI6:%d <-> %pI6:%d [%s-case]\n",
				ci, sync->flow_rule_id,
				sync->flow_ip, ntohs(sync->flow_ident),
				sync->return_ip, ntohs(sync->return_ident),
				ipa_uplink_case ? "UL" : "DL");
		/*
		 * UL = LAN->WAN, DL = WAN->LAN. In UL-init flows FROM==LAN, so
		 * from->to is UL. In DL-init flows FROM==WAN, so from->to is DL.
		 * Derive the physical direction label from ipa_uplink_case.
		 */
		IPAFEDBG_LOW("%px: %s(from->to) pkts:%u bytes:%llu | %s(to->from) pkts:%u bytes:%llu\n",
				ci,
				ipa_uplink_case ? "UL" : "DL",
				from_rx_packet_count, from_rx_byte_count,
				ipa_uplink_case ? "DL" : "UL",
				to_rx_packet_count, to_rx_byte_count);
		IPAFEDBG_LOW("%px: raw flow_rx:%u/%llu return_rx:%u/%llu\n",
				ci,
				sync->flow_rx_packet_count, sync->flow_rx_byte_count,
				sync->return_rx_packet_count, sync->return_rx_byte_count);
		IPAFEDBG_LOW("%px: raw flow_tx:%u/%llu return_tx:%u/%llu\n",
				ci,
				sync->flow_tx_packet_count, sync->flow_tx_byte_count,
				sync->return_tx_packet_count, sync->return_tx_byte_count);

#ifdef ECM_MULTICAST_ENABLE
		if (ecm_ip_addr_is_multicast(to_ip)) {
			/*
			 * The amount of data *sent* by the ECM multicast connection 'from' side is the amount the IPA has *received* in the 'flow' direction.
			 */
			ecm_db_multicast_connection_data_totals_update(ci, true, from_rx_byte_count, from_rx_packet_count);
			ecm_db_multicast_connection_data_totals_update(ci, false, to_rx_byte_count, to_rx_packet_count);
			ecm_db_multicast_connection_interface_heirarchy_stats_update(ci, from_rx_byte_count, from_rx_packet_count);

			/*
			 * Update interface statistics
			 */
			ecm_interface_multicast_stats_update(ci, from_tx_packet_count, from_tx_byte_count, from_rx_packet_count, from_rx_byte_count,
										to_tx_packet_count, to_tx_byte_count, to_rx_packet_count, to_rx_byte_count);

			ECM_IP_ADDR_TO_NIN6_ADDR(origin6, from_ip);
			ECM_IP_ADDR_TO_NIN6_ADDR(group6, to_ip);

			/*
			 * Update IP multicast routing cache stats
			 */
			ip6mr_mfc_stats_update(&init_net, &origin6, &group6, from_rx_packet_count,
								 from_rx_byte_count, from_rx_packet_count, from_rx_byte_count);
		} else
#endif
		{
			/*
			 * The amount of data *sent* by the ECM connection 'from' side is the amount the IPA has *received* in the 'flow' direction.
			 */
			ecm_db_connection_data_totals_update(ci, true, from_rx_byte_count, from_rx_packet_count);

			/*
			 * The amount of data *sent* by the ECM connection 'to' side is the amount the IPA has *received* in the 'return' direction.
			 */
			ecm_db_connection_data_totals_update(ci, false, to_rx_byte_count, to_rx_packet_count);

			/*
			 * Update interface statistics
			 */
			ecm_interface_stats_update(ci, from_tx_packet_count, from_tx_byte_count, from_rx_packet_count, from_rx_byte_count,
						to_tx_packet_count, to_tx_byte_count, to_rx_packet_count, to_rx_byte_count);
		}

		/*
		 * As packets have been accelerated we have seen some action.
		 */
		ecm_front_end_connection_action_seen(feci);
	}

	switch(sync->reason) {
	case IPA_RULE_SYNC_REASON_DESTROY:
		/*
		 * This is the final sync from the IPA for a connection whose acceleration was
		 * terminated by the ecm.
		 * NOTE: We take no action here since that is performed by the destroy message ack.
		 */
		IPAFEDBG_LOW("%px: conn serial:%u IPv6 ECM final sync reason:%d\n",
				ci, sync->flow_rule_id, sync->reason);
		IPAFEDBG_LOW("%px: " ECM_IP_ADDR_OCTAL_FMT ":%d -> " ECM_IP_ADDR_OCTAL_FMT ":%d\n",
				ci,
				ECM_IP_ADDR_TO_OCTAL(flow_ip), ntohs(sync->flow_ident),
				ECM_IP_ADDR_TO_OCTAL(return_ip), ntohs(sync->return_ident));

		/*
		 * If there is no tx/rx packets to update the other linux subsystems, we shouldn't continue
		 * for the sync message which comes as a final sync for the ECM initiated destroy request.
		 * Because this means the connection is not active for sometime and adding this delta time
		 * to the conntrack timeout will update it eventhough there is no traffic for this connection.
		 * When the CT is in destroy status, find ct could cause ct
		 * destroyed again
		 */
		if ((!from_tx_packet_count && !to_tx_packet_count)
				|| (ci->flags & ECM_DB_CONNECTION_FLAGS_DEFUNCT_CT_DESTROYED)) {
			ecm_front_end_connection_deref(feci);
			ecm_db_connection_deref(ci);
			return;
		}
		break;
	case IPA_RULE_SYNC_REASON_FLUSH:
	case IPA_RULE_SYNC_REASON_EVICT:
	case IPA_RULE_SYNC_REASON_FLUSH_SWITCH_AE:
		/*
		 * IPA has ended acceleration without instruction from the ECM.
		 */
		IPAFEDBG_LOW("%px: conn serial:%u IPv6 IPA final sync reason:%d\n",
				ci, sync->flow_rule_id, sync->reason);
		IPAFEDBG_LOW("%px: " ECM_IP_ADDR_OCTAL_FMT ":%d -> " ECM_IP_ADDR_OCTAL_FMT ":%d\n",
				ci,
				ECM_IP_ADDR_TO_OCTAL(flow_ip), ntohs(sync->flow_ident),
				ECM_IP_ADDR_TO_OCTAL(return_ip), ntohs(sync->return_ident));

		/*
		 * IPA Decelerated the connection
		 */
		feci->accel_ceased(feci);
		break;
	default:
		if (ecm_db_connection_is_routed_get(ci)) {
			/*
			 * Update the neighbour entry for the ECM FROM IP address.
			 */
			neigh = ecm_interface_ipv6_neigh_get(feci, ECM_DB_OBJ_DIR_FROM, from_ip);
			if (!neigh) {
				IPAFEDBG_LOW("Neighbour entry for " ECM_IP_ADDR_OCTAL_FMT " not found\n", ECM_IP_ADDR_TO_OCTAL(from_ip));
			} else {
				if (from_tx_packet_count) {
					IPAFEDBG_LOW("Neighbour entry event send for " ECM_IP_ADDR_OCTAL_FMT ": %px\n", ECM_IP_ADDR_TO_OCTAL(from_ip), neigh);
					neigh_event_send(neigh, NULL);
				}

				neigh_release(neigh);
			}

			/*
			 * Update the neighbour entry for the ECM TO IP address.
			 */
			neigh = ecm_interface_ipv6_neigh_get(feci, ECM_DB_OBJ_DIR_TO, to_ip);
			if (!neigh) {
				IPAFEDBG_LOW("Neighbour entry for " ECM_IP_ADDR_OCTAL_FMT " not found\n", ECM_IP_ADDR_TO_OCTAL(to_ip));
			} else {
				if (to_tx_packet_count) {
					IPAFEDBG_LOW("Neighbour entry event send for " ECM_IP_ADDR_OCTAL_FMT ": %px\n", ECM_IP_ADDR_TO_OCTAL(to_ip), neigh);
					neigh_event_send(neigh, NULL);
				}

				neigh_release(neigh);
			}
		}
	}

	/*
	 * If connection should be re-generated then we need to force a deceleration
	 */
	if (unlikely(ecm_db_connection_regeneration_required_peek(ci))) {
		IPAFEDBG_LOW("%px: conn serial:%u IPv6 generation changing - terminating acceleration\n",
				ci, sync->flow_rule_id);
		IPAFEDBG_LOW("%px: " ECM_IP_ADDR_OCTAL_FMT ":%d -> " ECM_IP_ADDR_OCTAL_FMT ":%d\n",
				ci,
				ECM_IP_ADDR_TO_OCTAL(flow_ip), ntohs(sync->flow_ident),
				ECM_IP_ADDR_TO_OCTAL(return_ip), ntohs(sync->return_ident));
		feci->decelerate(feci);
	}

	ecm_front_end_connection_deref(feci);
	ecm_db_connection_deref(ci);

sync_conntrack:
	;

	/*
	 * Create a tuple so as to be able to look up a conntrack connection
	 */
	memset(&tuple, 0, sizeof(tuple));
	ECM_IP_ADDR_TO_NIN6_ADDR(tuple.src.u3.in6, flow_ip);
	tuple.src.u.all = sync->flow_ident;
	tuple.src.l3num = AF_INET6;

	ECM_IP_ADDR_TO_NIN6_ADDR(tuple.dst.u3.in6, return_ip);
	tuple.dst.dir = IP_CT_DIR_ORIGINAL;
	tuple.dst.protonum = (uint8_t)sync->protocol;
	tuple.dst.u.all = sync->return_ident;

	IPAFEDBG_LOW("Conntrack sync, lookup conntrack connection using proto:%d\n",
			(int)tuple.dst.protonum);
	IPAFEDBG_LOW(" src_addr: " ECM_IP_ADDR_OCTAL_FMT ":%d\n",
			ECM_IP_ADDR_TO_OCTAL(flow_ip), (int)ntohs(tuple.src.u.all));
	IPAFEDBG_LOW(" dest_addr: " ECM_IP_ADDR_OCTAL_FMT ":%d\n",
			ECM_IP_ADDR_TO_OCTAL(return_ip), (int)ntohs(tuple.dst.u.all));

	/*
	 * Look up conntrack connection
	 */
	h = nf_conntrack_find_get(&init_net, &nf_ct_zone_dflt, &tuple);
	if (!h) {
		IPAFEWARN("%px: IPA Sync: no conntrack connection\n", sync);

		/*
		 * conntrack entry is gone but ECM may still have this connection
		 * accelerated (e.g. if the conntrack DESTROY event was missed).
		 * Re-look up the ECM connection and defunct it so the FST entry
		 * and filter rules are cleaned up.
		 */
		ci = ecm_db_connection_find_and_ref_hash_first(flow_ip, return_ip_xlate,
							       sync->protocol,
							       (int)ntohs(sync->flow_ident),
							       (int)ntohs(sync->return_ident_xlate));
		if (ci) {
			IPAFEWARN("%px: IPA Sync: defuncting orphaned ECM connection %px"
				  " (conntrack gone, proto=%d)\n",
				  sync, ci, sync->protocol);
			IPAFEWARN("%px: src=" ECM_IP_ADDR_OCTAL_FMT ":%d dst=" ECM_IP_ADDR_OCTAL_FMT ":%d\n",
				  sync,
				  ECM_IP_ADDR_TO_OCTAL(flow_ip), ntohs(sync->flow_ident),
				  ECM_IP_ADDR_TO_OCTAL(return_ip_xlate), ntohs(sync->return_ident_xlate));
			ecm_db_connection_make_defunct(ci);
			ecm_db_connection_deref(ci);
		}
		return;
	}

	ct = nf_ct_tuplehash_to_ctrack(h);
#if (LINUX_VERSION_CODE < KERNEL_VERSION(4, 9, 0))
	NF_CT_ASSERT(ct->timeout.data == (unsigned long)ct);
#endif
	IPAFEDBG_LOW("%px: IPA Sync: conntrack connection\n", ct);

	ecm_front_end_flow_and_return_directions_get(ct, from_ip, 6, &flow_dir, &return_dir);

	/*
	 * sync->inc_ticks is (ts_live - ts_cached) for this entry's hardware
	 * Time_Stamp. It is a per-entry activity flag with no direction semantics
	 * baked in - the observed IPA behavior is that some entries (typically
	 * TCP) may not have their Time_Stamp written back on every hit while
	 * others (typically UDP) do. Byte/packet counters advance independently
	 * of Time_Stamp. Gate only the ct->timeout bump on inc_ticks, and always
	 * fall through to byte/packet accounting so we do not drop counts on
	 * entries whose Time_Stamp did not move this sync interval.
	 */
	if (!stats_only && !test_bit(IPS_FIXED_TIMEOUT_BIT, &ct->status)) {
		if (sync->inc_ticks) {
			/*
			 * Convert ms ticks from the IPA to jiffies. We know that inc_ticks is small
			 * and we expect HZ to be small too so we can multiply without worrying about
			 * wrap-around problems.  We add a rounding constant to ensure that the different
			 * time bases don't cause truncation errors.
			 */
			spin_lock_bh(&ct->lock);
#if (LINUX_VERSION_CODE < KERNEL_VERSION(4, 9, 0))
			ct->timeout.expires += delta_jiffies;
#else
			ct->timeout += delta_jiffies;
#endif
			spin_unlock_bh(&ct->lock);
		} else {
			DEBUG_TRACE("sync_inc_ticks: %d\n", sync->inc_ticks);
			DEBUG_TRACE("udp timeouts not updated\n");
		}
	}
	{
		struct nf_conn_acct *ca = nf_conn_acct_find(ct);
		acct = ca ? ca->counter : NULL;
	}
	if (acct) {
		spin_lock_bh(&ct->lock);
		atomic64_add(from_rx_packet_count, &acct[flow_dir].packets);
		atomic64_add(from_rx_byte_count, &acct[flow_dir].bytes);

		atomic64_add(to_rx_packet_count, &acct[return_dir].packets);
		atomic64_add(to_rx_byte_count, &acct[return_dir].bytes);
		spin_unlock_bh(&ct->lock);
	}

	switch (sync->protocol) {
	case IPPROTO_TCP:
	{
		/*
		 * sync->flow_ / sync->return_ TCP fields are IPA-convention (LAN side = flow).
		 * flow_dir/return_dir are ECM-oriented; remap for DL so LAN-side values
		 * land in the REPLY slot and WAN-side values in the ORIGINAL slot.
		 */
		int tcp_flow_dir = ipa_uplink_case ? flow_dir : return_dir;
		int tcp_return_dir = ipa_uplink_case ? return_dir : flow_dir;

		spin_lock_bh(&ct->lock);
		if (ct->proto.tcp.seen[tcp_flow_dir].td_maxwin < sync->flow_max_window) {
			ct->proto.tcp.seen[tcp_flow_dir].td_maxwin = sync->flow_max_window;
		}
		if ((int32_t)(ct->proto.tcp.seen[tcp_flow_dir].td_end - sync->flow_end) < 0) {
			ct->proto.tcp.seen[tcp_flow_dir].td_end = sync->flow_end;
		}
		if ((int32_t)(ct->proto.tcp.seen[tcp_flow_dir].td_maxend - sync->flow_max_end) < 0) {
			ct->proto.tcp.seen[tcp_flow_dir].td_maxend = sync->flow_max_end;
		}
		if (ct->proto.tcp.seen[tcp_return_dir].td_maxwin < sync->return_max_window) {
			ct->proto.tcp.seen[tcp_return_dir].td_maxwin = sync->return_max_window;
		}
		if ((int32_t)(ct->proto.tcp.seen[tcp_return_dir].td_end - sync->return_end) < 0) {
			ct->proto.tcp.seen[tcp_return_dir].td_end = sync->return_end;
		}
		if ((int32_t)(ct->proto.tcp.seen[tcp_return_dir].td_maxend - sync->return_max_end) < 0) {
			ct->proto.tcp.seen[tcp_return_dir].td_maxend = sync->return_max_end;
		}
		spin_unlock_bh(&ct->lock);
	}
		break;
	case IPPROTO_UDP:
		/*
		 * In Linux connection track, UDP flow has two timeout values:
		 * /proc/sys/net/netfilter/nf_conntrack_udp_timeout:
		 * 	this is for uni-direction UDP flow, normally its value is 60 seconds
		 * /proc/sys/net/netfilter/nf_conntrack_udp_timeout_stream:
		 * 	this is for bi-direction UDP flow, normally its value is 180 seconds
		 *
		 * Linux will update timer of UDP flow to stream timeout once it seen packets
		 * in reply direction. But if flow is accelerated by NSS or IPA, Linux won't
		 * see any packets. So we have to do the same thing in our stats sync message.
		 */
		if (!test_bit(IPS_ASSURED_BIT, &ct->status) && acct) {
			u_int64_t reply_pkts = atomic64_read(&acct[IP_CT_DIR_REPLY].packets);

			if (reply_pkts != 0) {
				struct nf_conntrack_l4proto *l4proto __maybe_unused;
				unsigned int *timeouts;

				set_bit(IPS_SEEN_REPLY_BIT, &ct->status);
				set_bit(IPS_ASSURED_BIT, &ct->status);
#if (LINUX_VERSION_CODE < KERNEL_VERSION(4, 19, 0))
				l4proto = __nf_ct_l4proto_find(AF_INET6, IPPROTO_UDP);
				timeouts = nf_ct_timeout_lookup(&init_net, ct, l4proto);

				spin_lock_bh(&ct->lock);
				ct->timeout.expires = jiffies + timeouts[UDP_CT_REPLIED];
				spin_unlock_bh(&ct->lock);
#else
				timeouts = nf_ct_timeout_lookup(ct);
				if (!timeouts) {
					timeouts = udp_get_timeouts(nf_ct_net(ct));
				}

				spin_lock_bh(&ct->lock);
				ct->timeout = jiffies + timeouts[UDP_CT_REPLIED];
				spin_unlock_bh(&ct->lock);
#endif
			}
		}
		break;
	}

	/*
	 * Release connection
	 */
	nf_ct_put(ct);
}

/*
 * ecm_ipa_ipv6_stats_sync_callback()
 *	Callback handler from the IPA.
 */
static void ecm_ipa_ipv6_stats_sync_callback(void *app_data, struct ipa_ipv6_msg *nim)
{
	struct ipa_ipv6_conn_sync *sync;

	/*
	 * Only respond to sync messages
	 */
	if (nim->cm.type != IPA_RX_CONN_STATS_SYNC_MSG) {
		IPAFEDBG_LOW("Ignoring nim: %px - not sync: %d", nim, nim->cm.type);
		return;
	}
	sync = &nim->msg.conn_stats;

	ecm_ipa_ipv6_process_one_conn_sync_msg(sync, false);
}
/*
 * ecm_ipa_ipv6_get_accel_cmd_average_millis()
 */
static ssize_t ecm_ipa_ipv6_get_accel_cmd_avg_millis(struct file *file,
								char __user *user_buf,
								size_t sz, loff_t *ppos)
{
	unsigned long set;
	unsigned long samples;
	unsigned long avg;
	char *buf;
	int ret;

	buf = kmalloc(PAGE_SIZE, GFP_KERNEL);
	if (!buf) {
		return -ENOMEM;
	}

	/*
	 * Operate under our locks.
	 * Compute the average of the samples taken and seed the next set of samples with the result of this one.
	 */
	spin_lock_bh(&ecm_ipa_ipv6_lock);
	samples = ecm_ipa_ipv6_accel_cmd_time_avg_samples;
	set = ecm_ipa_ipv6_accel_cmd_time_avg_set;
	ecm_ipa_ipv6_accel_cmd_time_avg_samples /= ecm_ipa_ipv6_accel_cmd_time_avg_set;
	ecm_ipa_ipv6_accel_cmd_time_avg_set = 1;
	avg = ecm_ipa_ipv6_accel_cmd_time_avg_samples;
	spin_unlock_bh(&ecm_ipa_ipv6_lock);

	/*
	 * Convert average jiffies to milliseconds
	 */
	avg *= 1000;
	avg /= HZ;

	ret = snprintf(buf, (ssize_t)PAGE_SIZE, "avg=%lu\tsamples=%lu\tset_size=%lu\n", avg, samples, set);
	if (ret < 0) {
		kfree(buf);
		return -EFAULT;
	}

	ret = simple_read_from_buffer(user_buf, sz, ppos, buf, ret);
	kfree(buf);
	return ret;
}

/*
 * File operations for accel command average time.
 */
static struct file_operations ecm_ipa_ipv6_accel_cmd_avg_millis_fops = {
	.read = ecm_ipa_ipv6_get_accel_cmd_avg_millis,
};

/*
 * ecm_ipa_ipv6_get_decel_cmd_average_millis()
 */
static ssize_t ecm_ipa_ipv6_get_decel_cmd_avg_millis(struct file *file,
								char __user *user_buf,
								size_t sz, loff_t *ppos)
{
	unsigned long set;
	unsigned long samples;
	unsigned long avg;
	char *buf;
	int ret;

	buf = kmalloc(PAGE_SIZE, GFP_KERNEL);
	if (!buf) {
		return -ENOMEM;
	}

	/*
	 * Operate under our locks.
	 * Compute the average of the samples taken and seed the next set of samples with the result of this one.
	 */
	spin_lock_bh(&ecm_ipa_ipv6_lock);
	samples = ecm_ipa_ipv6_decel_cmd_time_avg_samples;
	set = ecm_ipa_ipv6_decel_cmd_time_avg_set;
	ecm_ipa_ipv6_decel_cmd_time_avg_samples /= ecm_ipa_ipv6_decel_cmd_time_avg_set;
	ecm_ipa_ipv6_decel_cmd_time_avg_set = 1;
	avg = ecm_ipa_ipv6_decel_cmd_time_avg_samples;
	spin_unlock_bh(&ecm_ipa_ipv6_lock);

	/*
	 * Convert average jiffies to milliseconds
	 */
	avg *= 1000;
	avg /= HZ;

	ret = snprintf(buf, (ssize_t)PAGE_SIZE, "avg=%lu\tsamples=%lu\tset_size=%lu\n", avg, samples, set);
	if (ret < 0) {
		kfree(buf);
		return -EFAULT;
	}

	ret = simple_read_from_buffer(user_buf, sz, ppos, buf, ret);
	kfree(buf);
	return ret;
}

/*
 * File operations for decel command average time.
 */
static struct file_operations ecm_ipa_ipv6_decel_cmd_avg_millis_fops = {
	.read = ecm_ipa_ipv6_get_decel_cmd_avg_millis,
};

/*
 * ecm_ipa_ipv6_get_stats_request_counter()
 */
static ssize_t ecm_ipa_ipv6_get_stats_request_counter(struct file *file,
								char __user *user_buf,
								size_t sz, loff_t *ppos)
{
	char *buf;
	int ret;

	buf = kmalloc(PAGE_SIZE, GFP_KERNEL);
	if (!buf) {
		return -ENOMEM;
	}

	ret = snprintf(buf, (ssize_t)PAGE_SIZE, "success=%lu\tfail=%lu\tnack=%lu\tts_success=%lu\t\n",
			ecm_ipa_ipv6_stats_request_success, ecm_ipa_ipv6_stats_request_fail,
			ecm_ipa_ipv6_stats_request_nack, ecm_ipa_ipv6_stats_ts_request_success);
	if (ret < 0) {
		kfree(buf);
		return -EFAULT;
	}

	ret = simple_read_from_buffer(user_buf, sz, ppos, buf, ret);
	kfree(buf);
	return ret;
}

/*
 * File operations for request stats.
 */
static struct file_operations ecm_ipa_ipv6_stats_request_counter_fops = {
	.read = ecm_ipa_ipv6_get_stats_request_counter,
};

/*
 * ecm_ipa_ipv6_queue_next_round()
 *	Queue the stats sync work for the next grid point, skipping the missed ones.
 *
 * The timer is armed one tick before the grid point, which the timer wheel
 * rounds up to the grid point itself.
 */
static void ecm_ipa_ipv6_queue_next_round(void)
{
	unsigned long int now = jiffies;

	do {
		ecm_ipa_ipv6_round_jiffies += ECM_IPA_IPV6_STATS_SYNC_PERIOD;
	} while (time_after_eq(now, ecm_ipa_ipv6_round_jiffies - 1));

	queue_delayed_work(ecm_ipa_ipv6_workqueue, &ecm_ipa_ipv6_work, ecm_ipa_ipv6_round_jiffies - 1 - now);
}

/*
 * ecm_ipa_ipv6_connection_sync_many_callback()
 *	Callback for conn_sync_many request message
 */
static void ecm_ipa_ipv6_connection_sync_many_callback(void *app_data, struct ipa_ipv6_msg *nim)
{
	struct ipa_ipv6_conn_sync_many_msg *nicsm = &nim->msg.conn_stats_many;
	int i;

	/*
	 * If ECM is terminating, don't process this final stats
	 */
	if (ecm_ipv6_terminate_pending) {
		return;
	}

	if (nim->cm.response == IPA_CMN_RESPONSE_ACK) {
		for (i = 0; i < nicsm->count; i++) {
			ecm_ipa_ipv6_process_one_conn_sync_msg(&nicsm->conn_sync[i],
					nim->cm.type == IPA_TX_CONN_STATS_SYNC_MANY_STATS_ONLY_MSG);
		}
		ecm_ipa_ipv6_sync_req_msg->msg.conn_stats_many.index = nicsm->next;
	} else {
		/*
		 * We get a NACK from FW, which should not happen, restart the request
		 */
		IPAFEWARN("IPv6 conn stats request failed, restarting\n");
		ecm_ipa_ipv6_stats_request_nack++;
		if (ecm_ipa_ipv6_sync_req_msg->cm.type == IPA_TX_CONN_STATS_SYNC_MANY_MSG)
			ecm_ipa_ipv6_next_ts_req_time = ecm_ipa_ipv6_round_jiffies;
		ecm_ipa_ipv6_sync_req_msg->msg.conn_stats_many.index = 0;
	}

	if (ecm_ipa_ipv6_sync_req_msg->msg.conn_stats_many.index != 0) {
		queue_delayed_work(ecm_ipa_ipv6_workqueue, &ecm_ipa_ipv6_work, 0);
	} else {
		ecm_ipa_ipv6_queue_next_round();
	}
}

/*
 * ecm_ipa_ipv6_stats_sync_req_work()
 *      Schedule delayed work to process connection stats and request next sync
 */
static void ecm_ipa_ipv6_stats_sync_req_work(struct work_struct *work)
{
	/*
	 * Prepare a ipa_ipv6_msg with CONN_STATS_SYNC_MANY request
	 */
	struct ipa_ipv6_conn_sync_many_msg *nicsm_req = &ecm_ipa_ipv6_sync_req_msg->msg.conn_stats_many;
	ipa_tx_status_t ipa_tx_status;
	int retry = 3, i = 0;
	bool stats_only;

	spin_lock_bh(&ecm_ipa_ipv6_lock);
	if (ecm_ipa_ipv6_accelerated_count == 0) {
		spin_unlock_bh(&ecm_ipa_ipv6_lock);
		IPAFEDBG_LOW("There is no accelerated IPv6 connection\n");
		goto reschedule;
	}
	spin_unlock_bh(&ecm_ipa_ipv6_lock);

	usleep_range(ECM_IPA_IPV6_STATS_SYNC_UDELAY - 100, ECM_IPA_IPV6_STATS_SYNC_UDELAY);

	/*
	 * If index is 0, we are starting a new round
	 */
	if (nicsm_req->index == 0) {
		/*
		 * The request type is chosen once per round so that all the pages of a
		 * round are of the same type. Every ECM_IPA_IPV6_STATS_TS_SYNC_PERIOD
		 * request stats + timestamp, otherwise request stats only. The grid
		 * point is used rather than jiffies so that the work latency cannot
		 * push the stats + timestamp request to a later round.
		 */
		if (time_after_eq(ecm_ipa_ipv6_round_jiffies, ecm_ipa_ipv6_next_ts_req_time)) {
			ecm_ipa_ipv6_sync_req_msg->cm.type = IPA_TX_CONN_STATS_SYNC_MANY_MSG;
			ecm_ipa_ipv6_next_ts_req_time = ecm_ipa_ipv6_round_jiffies + ECM_IPA_IPV6_STATS_TS_SYNC_PERIOD;
		} else {
			ecm_ipa_ipv6_sync_req_msg->cm.type = IPA_TX_CONN_STATS_SYNC_MANY_STATS_ONLY_MSG;
		}
	}

	stats_only = (ecm_ipa_ipv6_sync_req_msg->cm.type == IPA_TX_CONN_STATS_SYNC_MANY_STATS_ONLY_MSG);

	while (retry) {
		if (ecm_ipv6_terminate_pending) {
			return;
		}
		ipa_tx_status = ipa_be_ipv6_send_request(ecm_ipa_ipv6_mgr, ecm_ipa_ipv6_sync_req_msg);
		if (ipa_tx_status == IPA_TX_SUCCESS) {
			ecm_ipa_ipv6_stats_request_success++;
			if (!stats_only) {
				ecm_ipa_ipv6_stats_ts_request_success++;
			}
        		for (i = 0; i < nicsm_req->count; i++) {
				ecm_ipa_ipv6_process_one_conn_sync_msg(&nicsm_req->conn_sync[i], stats_only);
        		}

			nicsm_req->count = 0;
			if (nicsm_req->next != 0) {
				nicsm_req->index = nicsm_req->next;
				queue_delayed_work(ecm_ipa_ipv6_workqueue, &ecm_ipa_ipv6_work, 0);
			} else {
				nicsm_req->index = 0;
				ecm_ipa_ipv6_queue_next_round();
			}
			return;
		} else {
        		ecm_ipa_ipv6_stats_request_fail++;
        		retry--;
			IPAFEDBG_LOW("TX_NOT_OKAY, try again later\n");
        		usleep_range(100, 200);
                }
	}

	/*
	 * If a stats + timestamp round did not complete, do it again in the next round
	 */
	if (!stats_only) {
		ecm_ipa_ipv6_next_ts_req_time = ecm_ipa_ipv6_round_jiffies;
	}

reschedule:
	/*
	 * TX failed after retries, reschedule ourselves with fresh start
	 */
	nicsm_req->count = 0;
	nicsm_req->index = 0;
	ecm_ipa_ipv6_queue_next_round();
}

/*
 * ecm_ipa_ipv6_sync_queue_init
 *	Initialize the workqueue for ipv6 stats sync
 */
static bool ecm_ipa_ipv6_sync_queue_init(void)
{
	struct ipa_ipv6_conn_sync_many_msg *nicsm;

	/*
	 * Setup the connection sync msg/work/workqueue
	 */
	BUILD_BUG_ON(ECM_IPA_IPV6_STATS_SYNC_MANY_SIZE > U16_MAX);
	ecm_ipa_ipv6_sync_req_msg = kzalloc(ECM_IPA_IPV6_STATS_SYNC_BUF_SIZE, GFP_KERNEL);
	if (!ecm_ipa_ipv6_sync_req_msg) {
		return false;
	}

	ipa_ipv6_msg_init(ecm_ipa_ipv6_sync_req_msg, IPA_SPECIAL_INTERFACE_IPV6,
		IPA_TX_CONN_STATS_SYNC_MANY_MSG,
		sizeof(struct ipa_ipv6_conn_sync_many_msg),
		NULL,
		NULL);

	nicsm = &ecm_ipa_ipv6_sync_req_msg->msg.conn_stats_many;

	/*
	 * Start with index 0 and calculate the size of the conn stats array
	 */
	nicsm->index = 0;
	nicsm->size = ECM_IPA_IPV6_STATS_SYNC_MANY_SIZE;

	/*
	 * Align the rounds to the grid. The first stats + timestamp round is due
	 * one timestamp sync period from now.
	 */
	ecm_ipa_ipv6_round_jiffies = rounddown(jiffies, ECM_IPA_IPV6_STATS_SYNC_PERIOD);
	ecm_ipa_ipv6_next_ts_req_time = ecm_ipa_ipv6_round_jiffies + ECM_IPA_IPV6_STATS_TS_SYNC_PERIOD;

	ecm_ipa_ipv6_workqueue = create_singlethread_workqueue("ecm_ipa_ipv6_workqueue");
	if (!ecm_ipa_ipv6_workqueue) {
		kfree(ecm_ipa_ipv6_sync_req_msg);
		ecm_ipa_ipv6_sync_req_msg = NULL;
		return false;
	}
	ecm_ipa_ipv6_close_workqueue = create_singlethread_workqueue("ecm_ipa_ipv6_close_workqueue");
	if (!ecm_ipa_ipv6_close_workqueue) {
		destroy_workqueue(ecm_ipa_ipv6_workqueue);
		ecm_ipa_ipv6_workqueue = NULL;
		kfree(ecm_ipa_ipv6_sync_req_msg);
		ecm_ipa_ipv6_sync_req_msg = NULL;
		return false;
	}
	INIT_DELAYED_WORK(&ecm_ipa_ipv6_work, ecm_ipa_ipv6_stats_sync_req_work);
	ecm_ipa_ipv6_queue_next_round();

	return true;
}

/*
 * ecm_ipa_ipv6_sync_queue_exit
 *	 the workqueue for ipv4 stats sync
 */
static void ecm_ipa_ipv6_sync_queue_exit(void)
{
	/*
	 * Cancel the conn sync req work and destroy workqueue
	 */
	if (ecm_ipa_ipv6_workqueue) {
		cancel_delayed_work_sync(&ecm_ipa_ipv6_work);
		destroy_workqueue(ecm_ipa_ipv6_workqueue);
		ecm_ipa_ipv6_workqueue = NULL;
	}
	if (ecm_ipa_ipv6_close_workqueue) {
		destroy_workqueue(ecm_ipa_ipv6_close_workqueue);
		ecm_ipa_ipv6_close_workqueue = NULL;
	}
	if (ecm_ipa_ipv6_sync_req_msg) {
		kfree(ecm_ipa_ipv6_sync_req_msg);
		ecm_ipa_ipv6_sync_req_msg = NULL;
	}
}

/*
 * ecm_ipa_ipv6_accel_limit_mode_handler()
 *	Proc handler for accel_limit_mode.
 */
static int ecm_ipa_ipv6_accel_limit_mode_handler(ECM_CTL_TABLE_CONST struct ctl_table *ctl, int write, void *buffer, size_t *lenp, loff_t *ppos)
{
	int ret;
	uint32_t current_val;

	current_val = ecm_ipa_ipv6_accel_limit_mode;
	ret = proc_dointvec(ctl, write, buffer, lenp, ppos);
	if (ret || (!write)) {
		return ret;
	}

	if (ecm_ipa_ipv6_accel_limit_mode & ~(ECM_FRONT_END_ACCEL_LIMIT_MODE_FIXED | ECM_FRONT_END_ACCEL_LIMIT_MODE_UNLIMITED)) {
		IPAFEERR("ecm_ipa_ipv6_accel_limit_mode = %x bad\n", ecm_ipa_ipv6_accel_limit_mode);
		ecm_ipa_ipv6_accel_limit_mode = current_val;
		return -EINVAL;
	}

	return ret;
}

/*
 * ecm_ipa_ipv6_driver_fail_limit_default_handler()
 *	Proc handler for driver_fail_limit_default.
 */
static int ecm_ipa_ipv6_driver_fail_limit_default_handler(ECM_CTL_TABLE_CONST struct ctl_table *ctl, int write, void *buffer, size_t *lenp, loff_t *ppos)
{
	int ret;
	int current_val;

	current_val = ecm_ipa_ipv6_driver_fail_limit_default;
	ret = proc_dointvec(ctl, write, buffer, lenp, ppos);
	if (ret || (!write)) {
		return ret;
	}

	if (ecm_ipa_ipv6_driver_fail_limit_default < 0) {
		ecm_ipa_ipv6_driver_fail_limit_default = current_val;
		IPAFEERR("Invalid input, valid input is a positive integer\n");
		return -EINVAL;
	}

	return ret;
}

/*
 * ecm_ipa_ipv6_nack_limit_default_handler()
 *	Proc handler for nack_limit_default.
 */
static int ecm_ipa_ipv6_nack_limit_default_handler(ECM_CTL_TABLE_CONST struct ctl_table *ctl, int write, void *buffer, size_t *lenp, loff_t *ppos)
{
	int ret;
	int current_val;

	current_val = ecm_ipa_ipv6_nack_limit_default;
	ret = proc_dointvec(ctl, write, buffer, lenp, ppos);
	if (ret || (!write)) {
		return ret;
	}

	if (ecm_ipa_ipv6_nack_limit_default < 0) {
		ecm_ipa_ipv6_nack_limit_default = current_val;
		IPAFEERR("Invalid input, valid input is a positive integer\n");
		return -EINVAL;
	}

	return ret;
}

/*
 * ecm_ipa_ipv6_no_action_limit_default_handler()
 *	Proc handler for no_action_limit_default.
 */
static int ecm_ipa_ipv6_no_action_limit_default_handler(ECM_CTL_TABLE_CONST struct ctl_table *ctl, int write, void *buffer, size_t *lenp, loff_t *ppos)
{
	int ret;
	int current_val;

	current_val = ecm_ipa_ipv6_no_action_limit_default;
	ret = proc_dointvec(ctl, write, buffer, lenp, ppos);
	if (ret || (!write)) {
		return ret;
	}

	if (ecm_ipa_ipv6_no_action_limit_default < 0) {
		ecm_ipa_ipv6_no_action_limit_default = current_val;
		IPAFEERR("Invalid input, valid input is a positive integer\n");
		return -EINVAL;
	}

	return ret;
}

#ifdef CONFIG_XFRM
/*
 * ecm_ipa_ipv6_reject_acceleration_for_ipsec_handler()
 *	Proc handler for reject_acceleration_for_ipsec.
 */
static int ecm_ipa_ipv6_reject_acceleration_for_ipsec_handler(ECM_CTL_TABLE_CONST struct ctl_table *ctl, int write, void *buffer, size_t *lenp, loff_t *ppos)
{
	int ret;
	int current_val;

	current_val = ecm_ipa_ipv6_reject_acceleration_for_ipsec;
	ret = proc_dointvec(ctl, write, buffer, lenp, ppos);
	if (ret || (!write)) {
		return ret;
	}

	if ((ecm_ipa_ipv6_reject_acceleration_for_ipsec != 0) && (ecm_ipa_ipv6_reject_acceleration_for_ipsec != 1)) {
		ecm_ipa_ipv6_reject_acceleration_for_ipsec = current_val;
		IPAFEERR("Invalid input, valid input 0/1\n");
		return -EINVAL;
	}

	return ret;
}
#endif

static struct ctl_table ecm_ipa_ipv6_ctl_table[] = {
	{
		.procname	= "accel_limit_mode",
		.data		= &ecm_ipa_ipv6_accel_limit_mode,
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.proc_handler	= &ecm_ipa_ipv6_accel_limit_mode_handler,
	},
	{
		.procname	= "driver_fail_limit_default",
		.data		= &ecm_ipa_ipv6_driver_fail_limit_default,
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.proc_handler	= &ecm_ipa_ipv6_driver_fail_limit_default_handler,
	},
	{
		.procname	= "nack_limit_default",
		.data		= &ecm_ipa_ipv6_nack_limit_default,
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.proc_handler	= &ecm_ipa_ipv6_nack_limit_default_handler,
	},
	{
		.procname	= "no_action_limit_default",
		.data		= &ecm_ipa_ipv6_no_action_limit_default,
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.proc_handler	= &ecm_ipa_ipv6_no_action_limit_default_handler,
	},
#ifdef CONFIG_XFRM
	{
		.procname	= "reject_acceleration_for_ipsec",
		.data		= &ecm_ipa_ipv6_reject_acceleration_for_ipsec,
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.proc_handler	= &ecm_ipa_ipv6_reject_acceleration_for_ipsec_handler,
	},
#endif
};

/*
 * ecm_ipa_ipv6_init()
 */
int ecm_ipa_ipv6_init(struct dentry *dentry)
{
	int result = -1;
	bool sync_queue_ready = false;
	bool ipa_registered = false;

	struct dentry *ecm_stats_dentry = NULL;

	if (!ecm_front_end_is_feature_supported(ECM_FE_FEATURE_IPA)) {
		IPAFEDBG("IPA IPv6 is disabled\n");
		return 0;
	}

	ecm_ipa_common_ipc_log_init();

	IPAFEDBG("ECM IPA IPv6 init\n");


	if (!ecm_debugfs_create_dir("ecm_ipa_ipv6", dentry, &ecm_ipa_ipv6_dentry)) {
		IPAFEERR("Failed to create ecm ipa ipv6 directory in debugfs\n");
		ecm_ipa_common_ipc_log_exit();
		return result;
	}

	ecm_ipa_common_diag_low_debugfs_init(dentry);

	ecm_ipa_ipv6_ctl_table_header = register_sysctl(ECM_IPA_IPV6_PATH, ecm_ipa_ipv6_ctl_table);
	if (!ecm_ipa_ipv6_ctl_table_header) {
		IPAFEERR("Failed to create ecm ipa ipv6 directory in sysctl\n");
		goto task_cleanup;
	}

	ecm_debugfs_create_u32("accelerated_count", S_IRUGO, ecm_ipa_ipv6_dentry,
					(u32 *)&ecm_ipa_ipv6_accelerated_count);

	ecm_debugfs_create_u32("pending_accel_count", S_IRUGO, ecm_ipa_ipv6_dentry,
					(u32 *)&ecm_ipa_ipv6_pending_accel_count);

	ecm_debugfs_create_u32("pending_decel_count", S_IRUGO, ecm_ipa_ipv6_dentry,
					(u32 *)&ecm_ipa_ipv6_pending_decel_count);

	if (!ecm_debugfs_create_file("accel_cmd_avg_millis", S_IRUGO, ecm_ipa_ipv6_dentry,
					NULL, &ecm_ipa_ipv6_accel_cmd_avg_millis_fops)) {
		IPAFEERR("Failed to create ecm ipa ipv6 accel_cmd_avg_millis file in debugfs\n");
		goto task_cleanup;
	}

	if (!ecm_debugfs_create_file("decel_cmd_avg_millis", S_IRUGO, ecm_ipa_ipv6_dentry,
					NULL, &ecm_ipa_ipv6_decel_cmd_avg_millis_fops)) {
		IPAFEERR("Failed to create ecm ipa ipv6 decel_cmd_avg_millis file in debugfs\n");
		goto task_cleanup;
	}

	ecm_ipa_ported_ipv6_init(ecm_ipa_ipv6_dentry);

	if (!ecm_debugfs_create_file("stats_request_counter", S_IRUGO, ecm_ipa_ipv6_dentry,
					NULL, &ecm_ipa_ipv6_stats_request_counter_fops)) {
		IPAFEERR("Failed to create ecm ipa ipv6 stats_request_counter file in debugfs\n");
		goto task_cleanup;
	}

#ifdef ECM_NON_PORTED_SUPPORT_ENABLE
	if (!ecm_ipa_non_ported_ipv6_debugfs_init(ecm_ipa_ipv6_dentry)) {
		IPAFEERR("Failed to create ecm non-ported files in debugfs\n");
		goto task_cleanup;
	}
#endif

	if (!ecm_debugfs_lookup("stats", dentry, &ecm_stats_dentry)) {
		IPAFEERR("Stats dentry not created\n");
		goto task_cleanup;
	}

	if (ecm_ipa_stats_v6_debugfs_init(ecm_stats_dentry)) {
		IPAFEERR("Failed to create ecm_ipa_v6_exception_stats file in ecm\n");
		goto task_cleanup;
	}

	/*
	 * Register this module with the Linux IPA Network driver.
	 * Notify manager should be registered before the netfilter hooks. Because there
	 * is a possibility that the ECM can try to send acceleration messages to the
	 * acceleration engine without having an acceleration engine manager.
	 */
	if (!ecm_ipa_ipv6_sync_queue_init()) {
		IPAFEERR("Failed to init queue\n");
		goto task_cleanup;
	}
	sync_queue_ready = true;

#ifdef ECM_MULTICAST_ENABLE
#ifndef ECM_FRONT_END_NSS_ENABLE
	if (ecm_ipa_multicast_ipv6_init(ecm_ipa_ipv6_dentry)) {
		IPAFEERR("Failed to init ipa multicast\n");
		goto task_cleanup;
	}
#endif
#endif

	ecm_ipa_ipv6_mgr = ipa_ipv6_notify_register(ecm_ipa_ipv6_stats_sync_callback, ecm_ipa_ipv6_connection_sync_many_callback, NULL);
	if (!ecm_ipa_ipv6_mgr) {
		IPAFEERR("Failed to register with IPA\n");
		goto task_cleanup;
	}
	ipa_registered = true;
#ifdef CONFIG_NF_CONNTRACK_CHAIN_EVENTS
	if (nf_conntrack_register_notifier(&init_net,
			&ecm_ipa_ipv6_conntrack_notifier)) {
		IPAFEWARN("Failed to register IPv6 TCP state notifier\n");
	} else {
		ecm_ipa_ipv6_ct_notifier_registered = true;
	}
#endif

	return 0;

task_cleanup:

#ifdef CONFIG_NF_CONNTRACK_CHAIN_EVENTS
	if (ecm_ipa_ipv6_ct_notifier_registered) {
		nf_conntrack_unregister_notifier(&init_net,
			&ecm_ipa_ipv6_conntrack_notifier);
		ecm_ipa_ipv6_ct_notifier_registered = false;
	}
	#endif
	if (ipa_registered) {
		if (ecm_ipa_ipv6_close_workqueue)
			flush_workqueue(ecm_ipa_ipv6_close_workqueue);
		ipa_ipv6_notify_unregister();
		ipa_registered = false;
	}
	if (sync_queue_ready) {
		ecm_ipa_ipv6_sync_queue_exit();
	}
	if (ecm_ipa_ipv6_ctl_table_header) {
		unregister_sysctl_table(ecm_ipa_ipv6_ctl_table_header);
		ecm_ipa_ipv6_ctl_table_header = NULL;
	}
	ecm_debugfs_remove_recursive(ecm_ipa_ipv6_dentry);
	ecm_ipa_common_ipc_log_exit();
	return result;
}
EXPORT_SYMBOL(ecm_ipa_ipv6_init);

/*
 * ecm_ipa_ipv6_exit()
 */
void ecm_ipa_ipv6_exit(void)
{
	if (!ecm_front_end_is_feature_supported(ECM_FE_FEATURE_IPA)) {
		IPAFEDBG("IPA IPv6 is disabled\n");
		return;
	}

	IPAFEDBG("ECM IPA IPv6 Module exit\n");

#ifdef ECM_MULTICAST_ENABLE
#ifndef ECM_FRONT_END_NSS_ENABLE
	ecm_ipa_multicast_ipv6_exit();
#endif
#endif

	/*
	 * Unregister from the Linux IPA Network driver
	 */
#ifdef CONFIG_NF_CONNTRACK_CHAIN_EVENTS
	if (ecm_ipa_ipv6_ct_notifier_registered) {
		nf_conntrack_unregister_notifier(&init_net,
			&ecm_ipa_ipv6_conntrack_notifier);
		ecm_ipa_ipv6_ct_notifier_registered = false;
	}
#endif
	if (ecm_ipa_ipv6_close_workqueue)
		flush_workqueue(ecm_ipa_ipv6_close_workqueue);
	ipa_ipv6_notify_unregister();
	ecm_ipa_ipv6_sync_queue_exit();

	if (ecm_ipa_ipv6_ctl_table_header) {
		unregister_sysctl_table(ecm_ipa_ipv6_ctl_table_header);
		ecm_ipa_ipv6_ctl_table_header = NULL;
	}

	/*
	 * Remove the debugfs files recursively.
	 */
	if (ecm_ipa_ipv6_dentry) {
		ecm_debugfs_remove_recursive(ecm_ipa_ipv6_dentry);
	}

	ecm_ipa_common_ipc_log_exit();
}
EXPORT_SYMBOL(ecm_ipa_ipv6_exit);
