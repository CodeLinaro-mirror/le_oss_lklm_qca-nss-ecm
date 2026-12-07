/*
 **************************************************************************
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 * SPDX-License-Identifier: ISC
 **************************************************************************
 */

#include <linux/version.h>
#include <linux/types.h>
#include <linux/ip.h>
#include <net/ip.h>
#include <net/ipv6.h>
#include <linux/inet.h>
#include <linux/in.h>
#include <linux/etherdevice.h>
#include <linux/vmalloc.h>

/*
 * Debug output levels
 * 0 = OFF
 * 1 = ASSERTS / ERRORS
 * 2 = 1 + WARN
 * 3 = 2 + INFO
 * 4 = 3 + TRACE
 */
#define DEBUG_LEVEL 1

#include "ecm_types.h"
#include "ecm_db_types.h"
#include "ecm_state.h"
#include "ecm_tracker.h"
#include "ecm_classifier.h"
#include "ecm_db.h"
#include "ecm_sdx_stats.h"
#include "ecm_front_end_types.h"
#include "ecm_interface.h"

/*
 * Locking of the host_stats database - concurrency control
 */
DEFINE_SPINLOCK(ecm_sdx_stats_db_lock);			/* Protect the hash table using lock */

/*
 * Locking of the lan prefix arrays - concurrency control.
 * The prefix arrays are read by the host matching path, which runs from the
 * db listener callbacks in softirq context, and written by the lan_prefixes
 * sysctl handler in process context. This lock is kept separate from
 * ecm_sdx_stats_db_lock so that the two are never nested.
 */
DEFINE_SPINLOCK(ecm_sdx_stats_prefix_lock);		/* Protect the lan prefix arrays */

/*
 * Max message size
 */
#define ECM_SDX_STATS_MSG_SIZE 600

/*
 * Max number of lan prefixes tracked per address family.
 */
#define ECM_SDX_STATS_MAX_LAN_PREFIX 16

/*
 * Max lan_prefixes message size.
 * Worst case is one line per entry for each of the three arrays, where a line
 * is "ipv4_ippt[15] ip_addr=<40 char addr> prefix=<40 char mask>\n", plus a
 * count header per array.
 */
#define ECM_SDX_STATS_LAN_PREFIX_LINE_SIZE 128
#define ECM_SDX_STATS_LAN_PREFIX_MSG_SIZE \
	((3 * ECM_SDX_STATS_MAX_LAN_PREFIX * ECM_SDX_STATS_LAN_PREFIX_LINE_SIZE) + 256)

/*
 * Max per_client message size
 */
#define ECM_SDX_STATS_PER_CLIENT_MSG_SIZE 192

/*
 * Max interface type size
 */
#define ECM_SDX_STATS_MAX_INTERFACE_SIZE 50

/*
 * IPv4 hash table size information for packet stats.
 */
#define ECM_SDX_STATS_HASH_SHIFT 12
#define ECM_SDX_STATS_HASH_SIZE (1 << ECM_SDX_STATS_HASH_SHIFT)

/*
 * Hash function to generate hash key for a particular ip
 */
#define ecm_sdx_stats_conn_hash(key, saddr)		\
{			\
	key = ((saddr[0] ^ saddr[1] ^ saddr[2] ^ saddr[3]) % ECM_SDX_STATS_HASH_SIZE);	\
	key = hash_32(key, ECM_SDX_STATS_HASH_SHIFT);		\
}

/*
 * ecm_sdx_stats_htable hash_table
 */
static DEFINE_HASHTABLE(ecm_sdx_stats_htable, ECM_SDX_STATS_HASH_SHIFT);

/*
 * v4 subnets structure
 * This is required inorder to store only the host entries which are in the lan subnet
 */
struct ecm_sdx_stats_ipv4_lan_prefix {
	ip_addr_t ip_addr;		/* ip address */
	uint32_t prefix;		/* subnet info */
};

/*
 * Structure to store v6 prefixes
 * This is required inorder to store only the host entries which are in the lan prefix
 */
struct ecm_sdx_stats_ipv6_lan_prefix {
	ip_addr_t ip_addr;		/* ip address */
	uint8_t prefix;			/* prefix info */
};

/*
 * Prefix array selector for the lan_prefixes operations.
 */
enum ecm_sdx_stats_prefix_type {
	ECM_SDX_STATS_PREFIX_TYPE_V4,		/* v4 lan subnets */
	ECM_SDX_STATS_PREFIX_TYPE_V6,		/* v6 lan prefixes */
	ECM_SDX_STATS_PREFIX_TYPE_IPPT_V4,	/* v4 subnets for ippt */
	ECM_SDX_STATS_PREFIX_TYPE_MAX,
};

/*
 * ecm_sdx_stats_info_instance structure
 */
struct ecm_sdx_stats_info_instance {
	uint16_t num_of_pack_stat_nodes_v4;			/* number of v4 host entries */
	uint16_t num_of_pack_stat_nodes_v6;			/* number of v6 host entries */
	ip_addr_t per_ip_address;				/* ip for per ip client stats */
	ecm_db_iface_type_t packet_stats_iface_type;		/* iface_type on which call is up */

	/*
	 * Lan prefix arrays. A host is tracked if its address falls within any
	 * configured entry of the array for its address family. Entries are kept
	 * packed in [0, count) so the matching loops are bounded by the count.
	 */
	struct ecm_sdx_stats_ipv4_lan_prefix
		v4_prefix[ECM_SDX_STATS_MAX_LAN_PREFIX];	/* v4 subnet information */
	uint8_t v4_prefix_count;				/* configured v4 subnets */
	struct ecm_sdx_stats_ipv6_lan_prefix
		v6_prefix[ECM_SDX_STATS_MAX_LAN_PREFIX];	/* v6 prefix information */
	uint8_t v6_prefix_count;				/* configured v6 prefixes */
	struct ecm_sdx_stats_ipv4_lan_prefix
		ippt_v4_prefix[ECM_SDX_STATS_MAX_LAN_PREFIX];	/* v4 subnet information for ippt*/
	uint8_t ippt_v4_prefix_count;				/* configured ippt v4 subnets */
};

/*
 * ecm_sdx_stats_host_instance to store host stats
 */
struct ecm_sdx_stats_host_instance {
	ip_addr_t client_src_addr;		/* host ip address */
	uint8_t mac_addr[ETH_ALEN];		/* mac address of the host, all-zero if unresolved */
	uint64_t packet_stat_rx_byte_count;	/* total routed rx_bytes */
	uint64_t packet_stat_tx_byte_count;	/* total routed tx_bytes */
	uint64_t prev_stats_rx_byte_cout;	/* prev rx_bytes required for calculation.
						 * when reset is done from userspace.
						 */
	uint64_t prev_stats_tx_byte_cout;	/* prev tx_bytes required for calculation
						 * when reset is done from userspace.
						 */
	uint64_t prev_host_rx_byte_count;	/* prev host tx_bytes required for calculation
						 * when host is removed from ecm_db due to
						 * no connections but still host is in connected state.
						 */
	uint64_t prev_host_tx_byte_count;	/* prev host tx_bytes required for calculation
						 * when host is removed from ecm_db due to
						 * no connections but still host is in connected state.
						 */
};

/*
 * ecm_sdx_stats_list hash_list
 */
struct ecm_sdx_stats_list {
	struct ecm_sdx_stats_host_instance host_instance;	/* node to maintain host info */
	struct hlist_node ecm_packet_hash_list;			/* require for hlist */
};

/*
 * Global ecm_sdx_stats_info_instance
 */
struct ecm_sdx_stats_info_instance *ecm_sdx_stats_instance;

/*
 * ecm_sdx_stats_reset_all_host_stats()
 * 	Reset packet stats for all host from stats db.
 */
static void ecm_sdx_stats_reset_all_host_stats(void)
{
	struct ecm_sdx_stats_list *curr = NULL;
	struct ecm_db_host_instance *hi = NULL;
	struct hlist_node *tmp = NULL;
	char ip_addr[ECM_IP_ADDR_STR_BUFF_SIZE] = {0};
	uint64_t rx_bytes = 0;
	uint64_t tx_bytes = 0;
	uint64_t prev_host_rx = 0;
	uint64_t prev_host_tx = 0;
	int bkt = 0;

	DEBUG_TRACE("reset all host stats \n");
	spin_lock_bh(&ecm_sdx_stats_db_lock);
	hash_for_each_safe(ecm_sdx_stats_htable, bkt, tmp, curr, ecm_packet_hash_list) {
		if (curr != NULL) {
			ecm_ip_addr_to_string(ip_addr, curr->host_instance.client_src_addr);
			rx_bytes = curr->host_instance.packet_stat_rx_byte_count;
			tx_bytes = curr->host_instance.packet_stat_tx_byte_count;
			prev_host_rx = curr->host_instance.prev_host_rx_byte_count;
			prev_host_tx = curr->host_instance.prev_host_tx_byte_count;
			hi = ecm_db_host_find_and_ref(curr->host_instance.client_src_addr);

			if(hi) {
				curr->host_instance.prev_stats_rx_byte_cout += rx_bytes - prev_host_rx;
				curr->host_instance.prev_stats_tx_byte_cout += tx_bytes - prev_host_tx;
				ecm_db_host_deref(hi);
			} else {
				curr->host_instance.prev_stats_rx_byte_cout = 0;
				curr->host_instance.prev_stats_tx_byte_cout = 0;
			}

			DEBUG_TRACE("ip=%s, prev_rx=%llu & rx=%llu\n", ip_addr,
				curr->host_instance.prev_stats_rx_byte_cout, rx_bytes);
			DEBUG_TRACE("ip=%s, prev_tx=%llu & tx=%llu\n", ip_addr,
				curr->host_instance.prev_stats_tx_byte_cout, tx_bytes);
			curr->host_instance.packet_stat_rx_byte_count = 0;
			curr->host_instance.packet_stat_tx_byte_count = 0;
			curr->host_instance.prev_host_rx_byte_count = 0;
			curr->host_instance.prev_host_tx_byte_count = 0;
		}
	}
	spin_unlock_bh(&ecm_sdx_stats_db_lock);
}

/*
 * ecm_sdx_stats_reset_host_stats()
 * 	Reset stats for a particular host in db.
 */
static void ecm_sdx_stats_reset_host_stats(ip_addr_t host_ip)
{
	struct ecm_sdx_stats_list *curr = NULL;
	struct ecm_db_host_instance *hix = NULL;
	char ip_addr[ECM_IP_ADDR_STR_BUFF_SIZE] = {0};
	uint64_t rx_bytes = 0;
	uint64_t tx_bytes = 0;
	uint64_t prev_host_rx = 0;
	uint64_t prev_host_tx = 0;
	u32 key;

	ecm_ip_addr_to_string(ip_addr, host_ip);
	DEBUG_TRACE("reset host stats for ip_addr=%s\n", ip_addr);

	/*
	 * Get the ip address of the host and check if it already present in the list
	 * if it is then just update the corresponding rx and tx bytes
	 */
	ecm_sdx_stats_conn_hash(key, host_ip);
	spin_unlock_bh(&ecm_sdx_stats_db_lock);
	hash_for_each_possible(ecm_sdx_stats_htable, curr, ecm_packet_hash_list, key) {
		if(*(curr->host_instance.client_src_addr) == *(host_ip)) {
			rx_bytes = curr->host_instance.packet_stat_rx_byte_count;
			tx_bytes = curr->host_instance.packet_stat_tx_byte_count;
			prev_host_rx = curr->host_instance.prev_host_rx_byte_count;
			prev_host_tx = curr->host_instance.prev_host_tx_byte_count;
			hix = ecm_db_host_find_and_ref(curr->host_instance.client_src_addr);

			if(hix) {
				curr->host_instance.prev_stats_rx_byte_cout += rx_bytes - prev_host_rx;
				curr->host_instance.prev_stats_tx_byte_cout += tx_bytes - prev_host_tx;
				ecm_db_host_deref(hix);
			} else {
				curr->host_instance.prev_stats_rx_byte_cout = 0;
				curr->host_instance.prev_stats_tx_byte_cout = 0;
			}

			DEBUG_TRACE("ip=%s, prev_rx=%llu & rx=%llu\n", ip_addr,
				curr->host_instance.prev_stats_rx_byte_cout, rx_bytes);
			DEBUG_TRACE("ip=%s, prev_tx=%llu & tx=%llu\n", ip_addr,
				curr->host_instance.prev_stats_tx_byte_cout, tx_bytes);
			curr->host_instance.packet_stat_rx_byte_count = 0;
			curr->host_instance.packet_stat_tx_byte_count = 0;
			curr->host_instance.prev_host_rx_byte_count = 0;
			curr->host_instance.prev_host_tx_byte_count = 0;
		}
	}
	spin_unlock_bh(&ecm_sdx_stats_db_lock);
}

/*
 * ecm_sdx_stats_remove_host_stats()
 * 	Remove the host entry from db.
 */
static void ecm_sdx_stats_remove_host_stats(ip_addr_t host_ip)
{
	struct ecm_sdx_stats_list *curr = NULL;
	char ip_addr[ECM_IP_ADDR_STR_BUFF_SIZE] = {0};
	u32 key;

	ecm_ip_addr_to_string(ip_addr,host_ip);
	DEBUG_TRACE("ecm_sdx_stats_remove_host_stats called for ip=%s\n", ip_addr);

	/*
	 * Get the ip address of the host and check if it already present in the list
	 * if it is then just update the corresponding rx and tx bytes
	 */
	ecm_sdx_stats_conn_hash(key, host_ip);
	spin_lock_bh(&ecm_sdx_stats_db_lock);
	hash_for_each_possible(ecm_sdx_stats_htable, curr, ecm_packet_hash_list, key) {
		if(*(curr->host_instance.client_src_addr) == *(host_ip)) {
			DEBUG_TRACE("Remove host stats for ip_addr=%s\n", ip_addr);
			hash_del(&curr->ecm_packet_hash_list);
			if(ECM_IP_ADDR_IS_V4(host_ip)) {
				ecm_sdx_stats_instance->num_of_pack_stat_nodes_v4--;
			} else {
				ecm_sdx_stats_instance->num_of_pack_stat_nodes_v6--;
			}
			kfree(curr);
			break;
		}
	}
	spin_unlock_bh(&ecm_sdx_stats_db_lock);
}

/*
 * ecm_sdx_stats_prefix_flush()
 *	Drop all entries from one or all lan prefix arrays.
 *
 * Passing ECM_SDX_STATS_PREFIX_TYPE_MAX flushes every array.
 */
static void ecm_sdx_stats_prefix_flush(enum ecm_sdx_stats_prefix_type type)
{
	spin_lock_bh(&ecm_sdx_stats_prefix_lock);

	if (type == ECM_SDX_STATS_PREFIX_TYPE_V4 ||
		type == ECM_SDX_STATS_PREFIX_TYPE_MAX) {
		memset(ecm_sdx_stats_instance->v4_prefix, 0,
			sizeof(ecm_sdx_stats_instance->v4_prefix));
		ecm_sdx_stats_instance->v4_prefix_count = 0;
	}

	if (type == ECM_SDX_STATS_PREFIX_TYPE_V6 ||
		type == ECM_SDX_STATS_PREFIX_TYPE_MAX) {
		memset(ecm_sdx_stats_instance->v6_prefix, 0,
			sizeof(ecm_sdx_stats_instance->v6_prefix));
		ecm_sdx_stats_instance->v6_prefix_count = 0;
	}

	if (type == ECM_SDX_STATS_PREFIX_TYPE_IPPT_V4 ||
		type == ECM_SDX_STATS_PREFIX_TYPE_MAX) {
		memset(ecm_sdx_stats_instance->ippt_v4_prefix, 0,
			sizeof(ecm_sdx_stats_instance->ippt_v4_prefix));
		ecm_sdx_stats_instance->ippt_v4_prefix_count = 0;
	}

	spin_unlock_bh(&ecm_sdx_stats_prefix_lock);
	DEBUG_INFO("flushed lan prefixes type=%d\n", type);
}

/*
 * ecm_sdx_stats_flush_host_table()
 *	Flush all host stats entries from the hash table.
 */
static void ecm_sdx_stats_flush_host_table(void)
{
	struct ecm_sdx_stats_list *curr = NULL;
	struct hlist_node *tmp = NULL;
	int bkt = 0;

	DEBUG_TRACE("flush all host stats entries from the table\n");
	spin_lock_bh(&ecm_sdx_stats_db_lock);
	hash_for_each_safe(ecm_sdx_stats_htable, bkt, tmp, curr, ecm_packet_hash_list) {
		hash_del(&curr->ecm_packet_hash_list);
		kfree(curr);
	}
	ecm_sdx_stats_instance->num_of_pack_stat_nodes_v4 = 0;
	ecm_sdx_stats_instance->num_of_pack_stat_nodes_v6 = 0;
	spin_unlock_bh(&ecm_sdx_stats_db_lock);
}

/*
 * ecm_sdx_stats_ipv4_prefix_match()
 *	Check if host ip falls within a single v4 prefix entry.
 *
 * The stored prefix is a raw AND mask, not a cidr length.
 * Must be called with ecm_sdx_stats_prefix_lock held.
 */
static bool ecm_sdx_stats_ipv4_prefix_match(ip_addr_t host_ip,
			struct ecm_sdx_stats_ipv4_lan_prefix *entry)
{
	if ((host_ip[0] & entry->prefix) != (entry->ip_addr[0] & entry->prefix)) {
		return false;
	}

	DEBUG_TRACE("In lan_prefix ip=%u,host_ip=%u,mask1=%u,mask2=%u\n",
		*(entry->ip_addr),
		*(host_ip),
		host_ip[0] & entry->prefix,
		entry->ip_addr[0] & entry->prefix);
	return true;
}

/*
 * ecm_sdx_stats_ipv6_prefix_match()
 *	Check if host ip falls within a single v6 prefix entry.
 *
 * The stored prefix is a cidr length. ip_addr_t holds the most significant
 * group at index 3, so the full words are walked downwards from index 3 and
 * any leftover bits are compared with a mask on the next word down, which is
 * at index 3 - full_prefixes.
 * Must be called with ecm_sdx_stats_prefix_lock held.
 */
static bool ecm_sdx_stats_ipv6_prefix_match(ip_addr_t host_ip,
			struct ecm_sdx_stats_ipv6_lan_prefix *entry)
{
	int total_prefixes = 4;
	int prefix = entry->prefix;
	int full_prefixes = prefix / 32;
	int remaining_bits = prefix % 32;
	int partial_idx;
	uint32_t mask;

	if (prefix > 128) {
		DEBUG_WARN("invalid ipv6 prefix length=%d\n", prefix);
		return false;
	}

	DEBUG_TRACE("In lan_prefix full_prefixes=%d, remaining=%d",
		full_prefixes, remaining_bits);

	for (int prefix_idx = 3; prefix_idx >= (total_prefixes - full_prefixes); prefix_idx--) {
		DEBUG_TRACE("validate ipv6 host subnet prefix_idx=%u, h_pre=%u, s_pre=%u",
			prefix_idx, host_ip[prefix_idx], entry->ip_addr[prefix_idx]);
		if (host_ip[prefix_idx] != entry->ip_addr[prefix_idx]) {
			DEBUG_TRACE("In lan_prefix prefix=%d,ip_addr=%u,host_ip=%u \n",
				prefix, entry->ip_addr[prefix_idx], host_ip[prefix_idx]);
			return false;
		}
	}

	if ((remaining_bits > 0) && (full_prefixes < total_prefixes)) {
		partial_idx = 3 - full_prefixes;
		mask = (~0U << (32 - remaining_bits));
		DEBUG_TRACE("host remaning ip_addr=%u,host_ip=%u \n",
			entry->ip_addr[partial_idx], host_ip[partial_idx]);
		if ((host_ip[partial_idx] & mask) !=
			(entry->ip_addr[partial_idx] & mask)) {
			DEBUG_TRACE("host prefix remaning didn't match db_ip=%u,host_ip=%u \n",
				entry->ip_addr[partial_idx], host_ip[partial_idx]);
			return false;
		}
	}

	DEBUG_TRACE("host is in lan_prefix ip=%u,host_ip=%u\n",
		*(entry->ip_addr), *(host_ip));
	return true;
}

/*
 * ecm_sdx_stats_is_valid_lan_prefix()
 * 	Check if host ip is in same subnet as any of the configured lan prefixes.
 *
 * A v4 host is matched against the lan subnets first and then against the ippt
 * subnets. The two arrays are independent, so an ippt only configuration is
 * valid. An empty array matches nothing, so a host is rejected when no prefix
 * has been configured for its address family.
 */
static bool ecm_sdx_stats_is_valid_lan_prefix(ip_addr_t host_ip)
{
	bool matched = false;
	uint8_t i;

	spin_lock_bh(&ecm_sdx_stats_prefix_lock);

	if(ECM_IP_ADDR_IS_V4(host_ip)) {
		DEBUG_TRACE("validate ipv4 host prefix ip=%u", *(host_ip));

		for (i = 0; i < ecm_sdx_stats_instance->v4_prefix_count; i++) {
			if (ecm_sdx_stats_ipv4_prefix_match(host_ip,
					&ecm_sdx_stats_instance->v4_prefix[i])) {
				matched = true;
				goto done;
			}
		}

		for (i = 0; i < ecm_sdx_stats_instance->ippt_v4_prefix_count; i++) {
			if (ecm_sdx_stats_ipv4_prefix_match(host_ip,
					&ecm_sdx_stats_instance->ippt_v4_prefix[i])) {
				DEBUG_TRACE("host is in ippt_lan_prefix idx=%u\n", i);
				matched = true;
				goto done;
			}
		}
	} else {
		DEBUG_TRACE("validate ipv6 host subnet ip=%u", *(host_ip));

		for (i = 0; i < ecm_sdx_stats_instance->v6_prefix_count; i++) {
			if (ecm_sdx_stats_ipv6_prefix_match(host_ip,
					&ecm_sdx_stats_instance->v6_prefix[i])) {
				matched = true;
				goto done;
			}
		}
	}

done:
	spin_unlock_bh(&ecm_sdx_stats_prefix_lock);
	return matched;
}

/*
 * ecm_sdx_stats_resolve_host_mac_addr()
 *	Resolve the mac address currently associated with a host ip address.
 *	mac_addr is left as all-zero if it cannot be resolved (e.g. no arp/neighbour entry yet).
 */
static void ecm_sdx_stats_resolve_host_mac_addr(ip_addr_t host_ip, uint8_t *mac_addr)
{
	bool on_link;
	ip_addr_t gw_addr;
	char ip_addr[ECM_IP_ADDR_STR_BUFF_SIZE] = {0};

	memset(mac_addr, 0, ETH_ALEN);
	if (!ecm_interface_mac_addr_get(host_ip, mac_addr, &on_link, gw_addr, 0)) {
		ecm_ip_addr_to_string(ip_addr, host_ip);
		DEBUG_TRACE("Unable to resolve mac address for ip_addr=%s\n", ip_addr);
	}
}

/*
 * ecm_sdx_stats_insert_host_stats()
 *	Insert host to classifier db in_case if the host is not already present in db.
 */
static void ecm_sdx_stats_insert_host_stats(ip_addr_t host_ip, uint64_t host_rx,
			uint64_t host_tx, bool host_removed)
{
	struct ecm_sdx_stats_list *packet_list;
	char ip_addr[ECM_IP_ADDR_STR_BUFF_SIZE] = {0};
	u32 key;

	ecm_ip_addr_to_string(ip_addr, host_ip);
	DEBUG_TRACE("Insert host stats to db for ip_addr=%s\n", ip_addr);
	if (!ecm_sdx_stats_is_valid_lan_prefix(host_ip)) {
		DEBUG_TRACE("host entry is not in lan_subnet ip_addr=%s\n", ip_addr);
		return;
	}

	packet_list = (struct ecm_sdx_stats_list *)
	                kmalloc(sizeof(struct ecm_sdx_stats_list), GFP_KERNEL);
	if (unlikely(!packet_list)) {
		DEBUG_WARN("Memory allocation failed for packet_list \n");
		return;
	}

	ECM_IP_ADDR_COPY(packet_list->host_instance.client_src_addr, host_ip);
	ecm_sdx_stats_resolve_host_mac_addr(host_ip, packet_list->host_instance.mac_addr);
	packet_list->host_instance.packet_stat_rx_byte_count = host_rx;
	packet_list->host_instance.packet_stat_tx_byte_count = host_tx;
	packet_list->host_instance.prev_stats_rx_byte_cout = 0;
	packet_list->host_instance.prev_stats_tx_byte_cout = 0;
	packet_list->host_instance.prev_host_rx_byte_count = 0;
	packet_list->host_instance.prev_host_tx_byte_count = 0;

	/*
	 * This is required in scenarios where host is deleted from ecm db
	 * due to no connections,but still host is in connected state.
	 */
	if(host_removed) {
		packet_list->host_instance.prev_host_rx_byte_count += host_rx;
		packet_list->host_instance.prev_host_tx_byte_count += host_tx;
	}

	INIT_HLIST_NODE(&packet_list->ecm_packet_hash_list);
	ecm_sdx_stats_conn_hash(key, packet_list->host_instance.client_src_addr);
	DEBUG_TRACE("Insert host stats to db for ip_addr=%s key=%u \n", ip_addr, key);
	spin_lock_bh(&ecm_sdx_stats_db_lock);
	hash_add(ecm_sdx_stats_htable, &packet_list->ecm_packet_hash_list, key);
	spin_unlock_bh(&ecm_sdx_stats_db_lock);

	if(ECM_IP_ADDR_IS_V4(host_ip)) {
		ecm_sdx_stats_instance->num_of_pack_stat_nodes_v4++;
	} else {
		ecm_sdx_stats_instance->num_of_pack_stat_nodes_v6++;
	}
}

/*
 * ecm_sdx_stats_update_all_host_stats()
 *	To update stats for all the host in classifier db.
 */
void ecm_sdx_stats_update_all_host_stats(void)
{
	struct ecm_db_host_instance *hi;
	struct ecm_sdx_stats_list *curr = NULL;
	bool hash_entry_exists = false;
	char host_ip_addr[ECM_IP_ADDR_STR_BUFF_SIZE] = {0};
	uint64_t rx_bytes = 0;
	uint64_t tx_bytes = 0;
	uint64_t prev_rx = 0;
	uint64_t prev_tx = 0;
	uint64_t prev_host_rx = 0;
	uint64_t prev_host_tx = 0;
	uint64_t host_rx = 0;
	uint64_t host_tx = 0;
	ip_addr_t host_ip;
	u32 key;
	ecm_db_iface_type_t iface_type = ecm_sdx_stats_instance->packet_stats_iface_type;

	if(iface_type == ECM_DB_IFACE_TYPE_COUNT) {
		return;
	}

	hi = ecm_db_hosts_get_and_ref_first();
	while(hi) {
		struct ecm_db_host_instance *hin;
		hash_entry_exists = false;
		ECM_IP_ADDR_COPY(host_ip, hi->address);
		ecm_ip_addr_to_string(host_ip_addr, host_ip);
		host_rx = hi->rx_routed_bytes[iface_type];
		host_tx = hi->tx_routed_bytes[iface_type];

		if(host_rx == 0 && host_tx == 0) {
			DEBUG_TRACE("host stats are zero for ip=%s \n", host_ip_addr);
			goto next_hi_instance;
		}

		/*
		 * Get the ip address of the host and check if it already present in the list
		 * if it is then just update the corresponding rx and tx bytes
		 */
		ecm_sdx_stats_conn_hash(key, host_ip);
		DEBUG_TRACE("update host stats for host_ip=%s bh_type=%d \n", host_ip_addr, iface_type);
		spin_lock_bh(&ecm_sdx_stats_db_lock);
		hash_for_each_possible(ecm_sdx_stats_htable, curr, ecm_packet_hash_list, key) {
			if(*(curr->host_instance.client_src_addr) == *(host_ip)) {
				prev_rx = curr->host_instance.prev_stats_rx_byte_cout;
				prev_tx = curr->host_instance.prev_stats_tx_byte_cout;
				prev_host_rx = curr->host_instance.prev_host_rx_byte_count;
				prev_host_tx = curr->host_instance.prev_host_tx_byte_count;
				rx_bytes = host_rx;
				DEBUG_TRACE("host_ip=%s, ecm_rx=%llu, prev_rx=%llu, host_rx=%llu\n",
						host_ip_addr, rx_bytes, prev_rx, prev_host_rx);
				rx_bytes = prev_host_rx + rx_bytes - prev_rx;
				tx_bytes = host_tx;
				DEBUG_TRACE("host_ip=%s, ecm_tx=%llu, prev_tx=%llu, host_tx=%llu\n",
						host_ip_addr, tx_bytes, prev_tx, prev_host_tx);
				tx_bytes = prev_host_tx + tx_bytes - prev_tx;
				curr->host_instance.packet_stat_rx_byte_count = rx_bytes;
				curr->host_instance.packet_stat_tx_byte_count = tx_bytes;
				hash_entry_exists = true;
			}
		}
		spin_unlock_bh(&ecm_sdx_stats_db_lock);

		/*
		 * if it is not present then insert the new host entry to our hash list
		 */
		if(!hash_entry_exists) {
			ecm_sdx_stats_insert_host_stats(host_ip, host_rx, host_tx, false);
		}

next_hi_instance:
		hin = ecm_db_host_get_and_ref_next(hi);
		ecm_db_host_deref(hi);
		hi = hin;
	}
}

/*
 * ecm_sdx_stats_update_host_stats()
 *	Invoked when a connection is removed from the DB.
 */
void ecm_sdx_stats_update_host_stats(ip_addr_t host_ip, uint64_t host_rx,
			uint64_t host_tx, bool host_removed)
{
	struct ecm_sdx_stats_list *curr = NULL;
	bool hash_entry_exists = false;
	char ip_addr[ECM_IP_ADDR_STR_BUFF_SIZE] = {0};
	uint64_t rx_bytes = 0;
	uint64_t tx_bytes = 0;
	uint64_t prev_rx = 0;
	uint64_t prev_tx = 0;
	uint64_t prev_host_rx = 0;
	uint64_t prev_host_tx = 0;
	u32 key;
	ecm_db_iface_type_t iface_type = ecm_sdx_stats_instance->packet_stats_iface_type;

	if(iface_type == ECM_DB_IFACE_TYPE_COUNT) {
		DEBUG_TRACE("Packet stats is not supported, bh_type is NULL \n");
		return;
	}

	ecm_ip_addr_to_string(ip_addr, host_ip);
	DEBUG_TRACE("ecm_sdx_stats_update_host_stats for ip_addr=%s host_removed=%d bh_type=%d \n",
			ip_addr, host_removed, iface_type);

	/*
	 * Get the ip address of the host and check if it already present in the list
	 * if it is then just update the corresponding rx and tx bytes
	 */
	spin_lock_bh(&ecm_sdx_stats_db_lock);
	ecm_sdx_stats_conn_hash(key, host_ip);
	hash_for_each_possible(ecm_sdx_stats_htable, curr, ecm_packet_hash_list, key) {
		if(*(curr->host_instance.client_src_addr) == *(host_ip)) {
			prev_rx = curr->host_instance.prev_stats_rx_byte_cout;
			prev_tx = curr->host_instance.prev_stats_tx_byte_cout;
			prev_host_rx = curr->host_instance.prev_host_rx_byte_count;
			prev_host_tx = curr->host_instance.prev_host_tx_byte_count;
			rx_bytes = host_rx;
			DEBUG_TRACE("host_ip=%s, ecm_rx=%llu, prev_rx=%llu, host_rx=%llu\n",
					ip_addr, rx_bytes, prev_rx, prev_host_rx);
			rx_bytes = prev_host_rx + rx_bytes - prev_rx;
			tx_bytes = host_tx;
			DEBUG_TRACE("host_ip=%s, ecm_tx=%llu, prev_tx=%llu, host_tx=%llu\n",
					ip_addr, tx_bytes, prev_tx, prev_host_tx);
			tx_bytes = prev_host_tx + tx_bytes - prev_tx;
			curr->host_instance.packet_stat_rx_byte_count = rx_bytes;
			curr->host_instance.packet_stat_tx_byte_count = tx_bytes;
			hash_entry_exists = true;

			/*
			 * This is required in scenarios where host is deleted from ecm db
			 * due to no connections,but still host is in connected state.
			 */
			if(host_removed) {
				curr->host_instance.prev_host_rx_byte_count = rx_bytes;
				curr->host_instance.prev_host_tx_byte_count = tx_bytes;
				curr->host_instance.prev_stats_rx_byte_cout = 0;
				curr->host_instance.prev_stats_tx_byte_cout = 0;
			}
			break;
		}
	}
	spin_unlock_bh(&ecm_sdx_stats_db_lock);

	/*
	 * if it is not present then insert the new host entry to our hash list
	 */
	if(!hash_entry_exists) {
		ecm_sdx_stats_insert_host_stats(host_ip, host_rx, host_tx, host_removed);
	}
}

/*
 * ecm_sdx_stats_update_per_ip_stats()
 *	Invoked to update stats for particular ip.
 */
void ecm_sdx_stats_update_per_ip_stats(void)
{
	struct ecm_db_host_instance *hi, *hin;
	ecm_db_iface_type_t iface_type = ecm_sdx_stats_instance->packet_stats_iface_type;

	if(iface_type == ECM_DB_IFACE_TYPE_COUNT) {
		return;
	}

	hi = ecm_db_hosts_get_and_ref_first();
	while(hi) {
		if(*(ecm_sdx_stats_instance->per_ip_address) == *(hi->address)) {
			ecm_sdx_stats_update_host_stats(hi->address,
					hi->rx_routed_bytes[iface_type],
					hi->tx_routed_bytes[iface_type],
					false);
			ecm_db_host_deref(hi);
			break;
		}

		hin = ecm_db_host_get_and_ref_next(hi);
		ecm_db_host_deref(hi);
		hi = hin;
	}
}

/*
 * ecm_sdx_stats_handler_read()
 *	Proc handler function for packet stats read operation.
 */
int ecm_sdx_stats_handler_read(void *buffer, size_t *lenp, loff_t *ppos)
{
	struct ecm_sdx_stats_list *curr = NULL;
	struct hlist_node *tmp = NULL;
	char *read_buf;
	char sip_addr[ECM_IP_ADDR_STR_BUFF_SIZE] = {0};
	uint64_t rx_bytes = 0;
	uint64_t tx_bytes = 0;
	uint16_t num_connections_v4 = 0;
	uint16_t num_connections_v6 = 0;
	uint32_t ip6[4];
	int bkt = 0;
	int bytes = 0;
	int len;

	read_buf = vmalloc(ECM_SDX_STATS_HASH_SIZE * ECM_SDX_STATS_PER_CLIENT_MSG_SIZE *
			sizeof(char));
	if(!read_buf) {
		DEBUG_ERROR("read_buf memory allocation via vmalloc failed \n");
		return -ENOMEM;
	}

	memset(read_buf, 0, ECM_SDX_STATS_HASH_SIZE * ECM_SDX_STATS_PER_CLIENT_MSG_SIZE *
	 	sizeof(char));
	num_connections_v4 = ecm_sdx_stats_instance->num_of_pack_stat_nodes_v4;
	num_connections_v6 = ecm_sdx_stats_instance->num_of_pack_stat_nodes_v6;
	len = snprintf(read_buf, ECM_SDX_STATS_PER_CLIENT_MSG_SIZE,
			"<?xml version = '1.0' encoding = 'UTF-8'?>\n");
	bytes += len;
	len = snprintf(read_buf + bytes, ECM_SDX_STATS_PER_CLIENT_MSG_SIZE, "\t<packet_stats>\n");
	bytes += len;
	len = snprintf(read_buf + bytes, ECM_SDX_STATS_PER_CLIENT_MSG_SIZE, "\t\t<stats "
			"num_connections_v4=\"%u\" num_connections_v6=\"%u\" />\n",
			num_connections_v4,
			num_connections_v6);
	bytes += len;
	len = snprintf(read_buf + bytes, ECM_SDX_STATS_PER_CLIENT_MSG_SIZE, "\t\t<connections>\n");
	bytes += len;

	if (num_connections_v4 == 0 && num_connections_v6 == 0) {
		DEBUG_TRACE("no v4 and v6 connections in db \n");
		goto no_connections;
	}

	hash_for_each_safe(ecm_sdx_stats_htable, bkt, tmp, curr,
		ecm_packet_hash_list) {
		if (curr != NULL) {
			ecm_ip_addr_to_string(sip_addr, curr->host_instance.client_src_addr);
			DEBUG_TRACE("client_sip_addr=%s \n", sip_addr);
			rx_bytes = curr->host_instance.packet_stat_rx_byte_count;
			tx_bytes = curr->host_instance.packet_stat_tx_byte_count;
			if (ECM_IP_ADDR_IS_V4(curr->host_instance.client_src_addr)) {
				len = snprintf(read_buf + bytes, ECM_SDX_STATS_PER_CLIENT_MSG_SIZE,
				"\t\t\t<ipv4 "
				"client_addr=\"%s\" "
				"mac_addr=\"%pM\" "
				"rx_bytes=\"%llu\" tx_bytes=\"%llu\" />\n",
				sip_addr,
				curr->host_instance.mac_addr,
				rx_bytes, tx_bytes);
			} else {
				ECM_IP_ADDR_TO_NET_IPV6_ADDR(ip6,
					curr->host_instance.client_src_addr);
				len = snprintf(read_buf + bytes, ECM_SDX_STATS_PER_CLIENT_MSG_SIZE,
				"\t\t\t<ipv6 "
				"client_addr=\"%pI6\" "
				"mac_addr=\"%pM\" "
				"rx_bytes=\"%llu\" tx_bytes=\"%llu\" />\n",
				ip6,
				curr->host_instance.mac_addr,
				rx_bytes, tx_bytes);
			}
			bytes += len;
		}
	}

no_connections:
	len = snprintf(read_buf + bytes, ECM_SDX_STATS_PER_CLIENT_MSG_SIZE, "\t\t</connections>\n");
	bytes += len;
	len = snprintf(read_buf + bytes, ECM_SDX_STATS_PER_CLIENT_MSG_SIZE, "\t</packet_stats>\n");
	bytes += len;

	bytes = memory_read_from_buffer(buffer, *lenp, ppos, read_buf, bytes);
	*lenp = bytes;

	vfree(read_buf);
	return 0;
}

/*
 * ecm_sdx_stats_handler_write()
 *	Proc handler function for packet stats write operation.
 */
int ecm_sdx_stats_handler_write(void *buffer, size_t *lenp)
{
	char *buf;
	char *pfree;
	char *token;
	int count;
	count = *lenp;

	buf = kzalloc(ECM_SDX_STATS_MSG_SIZE * sizeof(char), GFP_KERNEL);
	if (!buf) {
		DEBUG_ERROR("buf creation failed");
		return -ENOMEM;
	}

	pfree = buf;
	memcpy(buf, buffer, count);
	DEBUG_INFO("buffer=%s \n", buf);

	token = strsep(&buf, " ");
	if(!token) {
		DEBUG_ERROR("Null token passed\n");
		goto fail;
	}

	if (!strncmp(token, "RESET_ALL", 9)) {
		ecm_sdx_stats_reset_all_host_stats();
	} else if (!strncmp(token, "FLUSH_ALL", 9)) {
		ecm_sdx_stats_flush_host_table();

		/*
		 * FLUSH_ALL also drops the LAN/IPPT prefixes, since it is issued
		 * around a backhaul switch and those prefixes are scoped to
		 * whichever backhaul was active when they were written.
		 */
		ecm_sdx_stats_prefix_flush(ECM_SDX_STATS_PREFIX_TYPE_MAX);

		/*
		 * Clear the backhaul type as well, so no stats are collected
		 * until userspace configures the new bh_type.
		 */
		ecm_sdx_stats_instance->packet_stats_iface_type = ECM_DB_IFACE_TYPE_COUNT;
	} else {
		DEBUG_ERROR("Invalid command passed \n");
		goto fail;
	}

	kfree(pfree);
	return 0;
fail:
	kfree(pfree);
	return -EINVAL;
}

/*
 * ecm_sdx_stats_per_client_handler_read()
 *	Proc handler function for packet stats read operation.
 */
int ecm_sdx_stats_per_client_handler_read(void *buffer, size_t *lenp, loff_t *ppos)
 {
	struct ecm_sdx_stats_list *curr = NULL;
	int bytes = 0;
	int len;
	char *read_buf;
	char sip_addr[ECM_IP_ADDR_STR_BUFF_SIZE] = {0};
	uint64_t rx_bytes = 0;
	uint64_t tx_bytes = 0;
	u32 key;
	uint32_t ip6[4];

	read_buf = kmalloc(ECM_SDX_STATS_MSG_SIZE * sizeof(char), GFP_KERNEL);
	if(!read_buf) {
		DEBUG_ERROR("read_buf memory allocation failed");
		return -ENOMEM;
	}

	len = snprintf(read_buf, ECM_SDX_STATS_MSG_SIZE,
			"<?xml version = '1.0' encoding = 'UTF-8'?>\n");
	bytes += len;
	len = snprintf(read_buf + bytes, ECM_SDX_STATS_MSG_SIZE, "\t<packet_stats>\n");
	bytes += len;

	if(ECM_IP_ADDR_IS_V4(ecm_sdx_stats_instance->per_ip_address)) {
		len = snprintf(read_buf + bytes, ECM_SDX_STATS_MSG_SIZE, "\t\t<stats "
			"num_connections_v4=\"%u\" num_connections_v6=\"%u\" />\n", 1, 0);
		bytes += len;
	} else {
		len = snprintf(read_buf + bytes, ECM_SDX_STATS_MSG_SIZE, "\t\t<stats "
			"num_connections_v4=\"%u\" num_connections_v6=\"%u\" />\n", 0, 1);
		bytes += len;
	}

	len = snprintf(read_buf + bytes, ECM_SDX_STATS_MSG_SIZE, "\t\t<connections>\n");
	bytes += len;

	ecm_sdx_stats_conn_hash(key, ecm_sdx_stats_instance->per_ip_address);
	hash_for_each_possible(ecm_sdx_stats_htable, curr, ecm_packet_hash_list, key) {
		if (*(curr->host_instance.client_src_addr) ==
				*(ecm_sdx_stats_instance->per_ip_address)) {
			ecm_ip_addr_to_string(sip_addr, curr->host_instance.client_src_addr);
			DEBUG_TRACE("client addr=%s \n", sip_addr);
			rx_bytes = curr->host_instance.packet_stat_rx_byte_count;
			tx_bytes = curr->host_instance.packet_stat_tx_byte_count;
			if (ECM_IP_ADDR_IS_V4(curr->host_instance.client_src_addr)) {
				len = snprintf(read_buf + bytes, ECM_SDX_STATS_MSG_SIZE,
				"\t\t\t<ipv4 "
				"client_addr=\"%s\" "
				"mac_addr=\"%pM\" "
				"rx_bytes=\"%llu\" tx_bytes=\"%llu\" />\n",
				sip_addr,
				curr->host_instance.mac_addr,
				rx_bytes, tx_bytes);
			} else {
				ECM_IP_ADDR_TO_NET_IPV6_ADDR(ip6,
					curr->host_instance.client_src_addr);
				len = snprintf(read_buf + bytes, ECM_SDX_STATS_MSG_SIZE,
				"\t\t\t<ipv6 "
				"client_addr=\"%pI6\" "
				"mac_addr=\"%pM\" "
				"rx_bytes=\"%llu\" tx_bytes=\"%llu\" />\n",
				ip6,
				curr->host_instance.mac_addr,
				rx_bytes, tx_bytes);
			}

			bytes += len;
			break;
		}
	}

	len = snprintf(read_buf + bytes, ECM_SDX_STATS_MSG_SIZE, "\t\t</connections>\n");
	bytes += len;
	len = snprintf(read_buf + bytes, ECM_SDX_STATS_MSG_SIZE, "\t</packet_stats>\n");
	bytes += len;

	DEBUG_TRACE("Dump packet stats\n");
	bytes = memory_read_from_buffer(buffer, *lenp, ppos, read_buf, bytes);
	*lenp = bytes;

	kfree(read_buf);
	return 0;
}

/*
 * ecm_sdx_stats_per_client_handler_write()
 *	Proc handler function for packet stats write operation.
 */
int ecm_sdx_stats_per_client_handler_write(void *buffer, size_t *lenp)
 {
	char *buf;
	char *pfree;
	char *token;
	int count;
	ip_addr_t ip_address;

	count = *lenp;
	buf = kzalloc(ECM_SDX_STATS_MSG_SIZE * sizeof(char), GFP_KERNEL);
	if (!buf) {
		 DEBUG_ERROR("buf creation failed");
		 return -ENOMEM;
	}

	pfree = buf;
	memcpy(buf, buffer, count);
	DEBUG_TRACE("per_client write_command_passed=%s", buf);

	token = strsep(&buf, " ");
	if(!token) {
		DEBUG_ERROR("Null token passed\n");
		goto fail;
	}

	if (!strncmp(token, "PER_IP_STATS", 12)) {
		DEBUG_INFO("update per_ip_address invoked \n");
		token = strsep(&buf, " ");
		if(!token || !ecm_string_to_ip_addr(ecm_sdx_stats_instance->per_ip_address,token)) {
			DEBUG_ERROR("null token or invalid ip passed \n");
			goto fail;
		}
	} else if (!strncmp(token, "RESET", 5)) {
		DEBUG_INFO("Reset per ip is invoked \n");
		token = strsep(&buf, " ");
		if(!token || !ecm_string_to_ip_addr(ip_address, token)) {
			DEBUG_ERROR("null token or invalid ip passed \n");
			goto fail;
		}

		ecm_sdx_stats_reset_host_stats(ip_address);
	}  else if (!strncmp(token, "DELETE", 6)) {
		token = strsep(&buf, " ");
		if(!token || !ecm_string_to_ip_addr(ip_address, token)) {
			DEBUG_ERROR("null token or invalid ip passed \n");
			goto fail;
		}

		ecm_sdx_stats_remove_host_stats(ip_address);
	} else {
		DEBUG_ERROR("Invalid command passed \n");
		goto fail;
	}

	kfree(pfree);
	return 0;
fail:
	kfree(pfree);
	return -EINVAL;
}
/*
* ecm_sdx_stats_interface_type_handler_read()
*	Proc handler function for packet stats interface_type read operation.
*/
int ecm_sdx_stats_interface_type_handler_read(void *buffer, size_t *lenp, loff_t *ppos)
{
	int bytes = 0;
	int len;
	char *read_buf;
	ecm_db_iface_type_t iface_type;

	read_buf = kmalloc(ECM_SDX_STATS_MAX_INTERFACE_SIZE * sizeof(char), GFP_KERNEL);
	if(!read_buf) {
		DEBUG_ERROR("read_buf memory allocation failed");
		return -ENOMEM;
	}

	iface_type = ecm_sdx_stats_instance->packet_stats_iface_type;
	len = scnprintf(read_buf + bytes, ECM_SDX_STATS_MSG_SIZE, "%d ", iface_type);
	bytes += len;
	len = scnprintf(read_buf + bytes, ECM_SDX_STATS_MSG_SIZE, "\n");
	bytes += len;

	DEBUG_TRACE("Dump packet_stats interface type\n");
	bytes = memory_read_from_buffer(buffer, *lenp, ppos, read_buf, bytes);
	*lenp = bytes;

	kfree(read_buf);
	return 0;
}

/*
 * ecm_sdx_stats_get_interface_type()
 *	Get the backhaul interface type passed to ecm.
 */
ecm_db_iface_type_t ecm_sdx_stats_get_interface_type(void)
{
	return ecm_sdx_stats_instance->packet_stats_iface_type;
}

/*
 * ecm_sdx_stats_interface_type_handler_write()
 *	Proc handler function for write operation on packet_stats_interface.
 */
int ecm_sdx_stats_interface_type_handler_write(void *buffer, size_t *lenp)
{
	char *buf;
	char *pfree;
	char *token;
	int count;

	count = *lenp;
	buf = kzalloc(ECM_SDX_STATS_MAX_INTERFACE_SIZE * sizeof(char), GFP_KERNEL);
	if (!buf) {
		 DEBUG_ERROR("buf creation failed");
		 return -ENOMEM;
	}

	pfree = buf;
	memcpy(buf, buffer, count);
	DEBUG_TRACE("interface command passed=%s", buf);

	token = strsep(&buf, " ");
	if (token && !strncmp(token, "bh_type", 7)) {
		DEBUG_INFO("Reset per ip is invoked \n");

		token = strsep(&buf, " ");
		if(!token) {
			DEBUG_ERROR("Null token passed\n");
			goto fail;
		}

		if(!strncmp(token, "wwan", 4)) {
			ecm_sdx_stats_instance->packet_stats_iface_type = ECM_DB_IFACE_TYPE_RAWIP;
			DEBUG_TRACE("iface_type=%d \n",
					ecm_sdx_stats_instance->packet_stats_iface_type);
		} else if(!strncmp(token, "eth", 3)) {
			/*
			 * VLAN interfaces are named as an Ethernet interface followed by
			 * a dot and VLAN ID (for example eth0.100).  Keep their stats
			 * separate from the parent Ethernet interface.
			 */
			if (strchr(token, '.')) {
				ecm_sdx_stats_instance->packet_stats_iface_type =
					ECM_DB_IFACE_TYPE_VLAN;
			} else {
				ecm_sdx_stats_instance->packet_stats_iface_type =
					ECM_DB_IFACE_TYPE_ETHERNET;
			}
			DEBUG_TRACE("iface_type=%d \n",
					ecm_sdx_stats_instance->packet_stats_iface_type);
		} else if(!strncmp(token, "NULL", 4)) {
			ecm_sdx_stats_instance->packet_stats_iface_type = ECM_DB_IFACE_TYPE_COUNT;
			DEBUG_TRACE("iface_type=%d \n",
					ecm_sdx_stats_instance->packet_stats_iface_type);

			/*
			 * Drop every configured prefix on backhaul teardown. Writes to
			 * lan_prefixes accumulate, so without this the arrays would
			 * retain stale subnets across teardowns until they filled up.
			 */
			ecm_sdx_stats_prefix_flush(ECM_SDX_STATS_PREFIX_TYPE_MAX);
		} else {
			goto fail;
		}
	} else {
		goto fail;
	}

	kfree(pfree);
	return 0;
fail:
	DEBUG_ERROR("Invalid command passed \n");
	kfree(pfree);
	return -EINVAL;
}


/*
 * ecm_sdx_stats_ipv4_prefix_add()
 *	Add a v4 subnet to the lan or ippt array.
 *
 * A duplicate add is ignored so that repeated writes for an unchanged profile
 * do not consume slots. Returns -ENOSPC when the array is full.
 */
static int ecm_sdx_stats_ipv4_prefix_add(ip_addr_t ip, uint32_t prefix, bool ippt_enabled)
{
	struct ecm_sdx_stats_ipv4_lan_prefix *arr;
	char ip_addr[ECM_IP_ADDR_STR_BUFF_SIZE] = {0};
	uint8_t *count;
	int ret = 0;
	uint8_t i;

	spin_lock_bh(&ecm_sdx_stats_prefix_lock);

	if (ippt_enabled) {
		arr = ecm_sdx_stats_instance->ippt_v4_prefix;
		count = &ecm_sdx_stats_instance->ippt_v4_prefix_count;
	} else {
		arr = ecm_sdx_stats_instance->v4_prefix;
		count = &ecm_sdx_stats_instance->v4_prefix_count;
	}

	for (i = 0; i < *count; i++) {
		if (ECM_IP_ADDR_MATCH(arr[i].ip_addr, ip) && arr[i].prefix == prefix) {
			DEBUG_TRACE("duplicate v4 prefix ignored idx=%u ippt=%d\n",
				i, ippt_enabled);
			goto done;
		}
	}

	if (*count == ECM_SDX_STATS_MAX_LAN_PREFIX) {
		DEBUG_WARN("v4 prefix array full ippt=%d, max=%d\n",
			ippt_enabled, ECM_SDX_STATS_MAX_LAN_PREFIX);
		ret = -ENOSPC;
		goto done;
	}

	ECM_IP_ADDR_COPY(arr[*count].ip_addr, ip);
	arr[*count].prefix = prefix;
	(*count)++;

	ecm_ip_addr_to_string(ip_addr, ip);
	DEBUG_INFO("added ipv4 prefix ip=%s, subnet=%u, ippt=%d, count=%u\n",
		ip_addr, prefix, ippt_enabled, *count);
done:
	spin_unlock_bh(&ecm_sdx_stats_prefix_lock);
	return ret;
}

/*
 * ecm_sdx_stats_ipv6_prefix_add()
 *	Add a v6 prefix to the lan array.
 *
 * A duplicate add is ignored so that repeated writes for an unchanged profile
 * do not consume slots. Returns -ENOSPC when the array is full.
 */
static int ecm_sdx_stats_ipv6_prefix_add(ip_addr_t ip, uint8_t prefix)
{
	struct ecm_sdx_stats_ipv6_lan_prefix *arr = ecm_sdx_stats_instance->v6_prefix;
	uint8_t *count = &ecm_sdx_stats_instance->v6_prefix_count;
	char ip_addr[ECM_IP_ADDR_STR_BUFF_SIZE] = {0};
	int ret = 0;
	uint8_t i;

	spin_lock_bh(&ecm_sdx_stats_prefix_lock);

	for (i = 0; (i < *count) && (i < ECM_SDX_STATS_MAX_LAN_PREFIX); i++) {
		if (ECM_IP_ADDR_MATCH(arr[i].ip_addr, ip) && arr[i].prefix == prefix) {
			DEBUG_TRACE("duplicate v6 prefix ignored idx=%u\n", i);
			goto done;
		}
	}

	if (*count >= ECM_SDX_STATS_MAX_LAN_PREFIX) {
		DEBUG_WARN("v6 prefix array full, max=%d\n", ECM_SDX_STATS_MAX_LAN_PREFIX);
		ret = -ENOSPC;
		goto done;
	}

	ECM_IP_ADDR_COPY(arr[*count].ip_addr, ip);
	arr[*count].prefix = prefix;
	(*count)++;

	ecm_ip_addr_to_string(ip_addr, ip);
	DEBUG_INFO("added ipv6 prefix ip=%s, prefix=%u, count=%u\n",
		ip_addr, prefix, *count);
done:
	spin_unlock_bh(&ecm_sdx_stats_prefix_lock);
	return ret;
}

/*
 * ecm_sdx_stats_ipv4_prefix_del()
 *	Remove a v4 subnet from the lan or ippt array.
 *
 * The array is an unordered match any set, so the hole is filled with the last
 * entry rather than shifting the tail down. Returns -ENOENT if not found.
 */
static int ecm_sdx_stats_ipv4_prefix_del(ip_addr_t ip, uint32_t prefix, bool ippt_enabled)
{
	struct ecm_sdx_stats_ipv4_lan_prefix *arr;
	uint8_t *count;
	int ret = -ENOENT;
	uint8_t i;

	spin_lock_bh(&ecm_sdx_stats_prefix_lock);

	if (ippt_enabled) {
		arr = ecm_sdx_stats_instance->ippt_v4_prefix;
		count = &ecm_sdx_stats_instance->ippt_v4_prefix_count;
	} else {
		arr = ecm_sdx_stats_instance->v4_prefix;
		count = &ecm_sdx_stats_instance->v4_prefix_count;
	}

	for (i = 0; i < *count; i++) {
		if (!ECM_IP_ADDR_MATCH(arr[i].ip_addr, ip) || arr[i].prefix != prefix) {
			continue;
		}

		arr[i] = arr[*count - 1];
		memset(&arr[*count - 1], 0, sizeof(arr[0]));
		(*count)--;
		ret = 0;
		DEBUG_INFO("deleted ipv4 prefix idx=%u ippt=%d, count=%u\n",
			i, ippt_enabled, *count);
		break;
	}

	spin_unlock_bh(&ecm_sdx_stats_prefix_lock);
	return ret;
}

/*
 * ecm_sdx_stats_ipv6_prefix_del()
 *	Remove a v6 prefix from the lan array.
 *
 * The array is an unordered match any set, so the hole is filled with the last
 * entry rather than shifting the tail down. Returns -ENOENT if not found.
 */
static int ecm_sdx_stats_ipv6_prefix_del(ip_addr_t ip, uint8_t prefix)
{
	struct ecm_sdx_stats_ipv6_lan_prefix *arr = ecm_sdx_stats_instance->v6_prefix;
	uint8_t *count = &ecm_sdx_stats_instance->v6_prefix_count;
	int ret = -ENOENT;
	uint8_t i;

	spin_lock_bh(&ecm_sdx_stats_prefix_lock);

	for (i = 0; i < *count; i++) {
		if (!ECM_IP_ADDR_MATCH(arr[i].ip_addr, ip) || arr[i].prefix != prefix) {
			continue;
		}

		arr[i] = arr[*count - 1];
		memset(&arr[*count - 1], 0, sizeof(arr[0]));
		(*count)--;
		ret = 0;
		DEBUG_INFO("deleted ipv6 prefix idx=%u, count=%u\n", i, *count);
		break;
	}

	spin_unlock_bh(&ecm_sdx_stats_prefix_lock);
	return ret;
}

/*
 * ecm_sdx_stats_lan_prefix_handler_read()
 *	Proc handler function for lan_prefixes read operation.
 *
 * Emits a count header per array followed by one indexed line per configured
 * entry. Empty slots are not printed. The v4 mask is stored as a raw AND mask
 * and is printed in dotted form; the v6 prefix is a cidr length.
 */
int ecm_sdx_stats_lan_prefix_handler_read(void *buffer, size_t *lenp, loff_t *ppos)
{
	struct ecm_sdx_stats_ipv4_lan_prefix v4[ECM_SDX_STATS_MAX_LAN_PREFIX];
	struct ecm_sdx_stats_ipv4_lan_prefix ippt[ECM_SDX_STATS_MAX_LAN_PREFIX];
	struct ecm_sdx_stats_ipv6_lan_prefix v6[ECM_SDX_STATS_MAX_LAN_PREFIX];
	uint8_t v4_count, v6_count, ippt_count;
	char ip_addr[ECM_IP_ADDR_STR_BUFF_SIZE] = {0};
	ip_addr_t mask_addr;
	char *read_buf;
	int bytes = 0;
	int len;
	uint8_t i;

	read_buf = kzalloc(ECM_SDX_STATS_LAN_PREFIX_MSG_SIZE * sizeof(char), GFP_KERNEL);
	if(!read_buf) {
		DEBUG_ERROR("read_buf memory allocation failed");
		return -ENOMEM;
	}

	/*
	 * Snapshot the arrays so that the formatting below, which is not trivial,
	 * runs outside the lock.
	 */
	spin_lock_bh(&ecm_sdx_stats_prefix_lock);
	v4_count = ecm_sdx_stats_instance->v4_prefix_count;
	v6_count = ecm_sdx_stats_instance->v6_prefix_count;
	ippt_count = ecm_sdx_stats_instance->ippt_v4_prefix_count;
	memcpy(v4, ecm_sdx_stats_instance->v4_prefix, sizeof(v4));
	memcpy(v6, ecm_sdx_stats_instance->v6_prefix, sizeof(v6));
	memcpy(ippt, ecm_sdx_stats_instance->ippt_v4_prefix, sizeof(ippt));
	spin_unlock_bh(&ecm_sdx_stats_prefix_lock);

	len = scnprintf(read_buf + bytes, ECM_SDX_STATS_LAN_PREFIX_MSG_SIZE - bytes,
			"ipv4 count=%u\n", v4_count);
	bytes += len;
	for (i = 0; i < v4_count; i++) {
		ecm_ip_addr_to_string(ip_addr, v4[i].ip_addr);
		ECM_HIN4_ADDR_TO_IP_ADDR(mask_addr, v4[i].prefix);
		len = scnprintf(read_buf + bytes, ECM_SDX_STATS_LAN_PREFIX_MSG_SIZE - bytes,
				"ipv4[%u] ip_addr=%s prefix=" ECM_IP_ADDR_DOT_FMT "\n",
				i, ip_addr, ECM_IP_ADDR_TO_DOT(mask_addr));
		bytes += len;
		DEBUG_TRACE("ipv4[%u] ip=%s, prefix=%u\n", i, ip_addr, v4[i].prefix);
	}

	len = scnprintf(read_buf + bytes, ECM_SDX_STATS_LAN_PREFIX_MSG_SIZE - bytes,
			"ipv4_ippt count=%u\n", ippt_count);
	bytes += len;
	for (i = 0; i < ippt_count; i++) {
		ecm_ip_addr_to_string(ip_addr, ippt[i].ip_addr);
		ECM_HIN4_ADDR_TO_IP_ADDR(mask_addr, ippt[i].prefix);
		len = scnprintf(read_buf + bytes, ECM_SDX_STATS_LAN_PREFIX_MSG_SIZE - bytes,
				"ipv4_ippt[%u] ip_addr=%s prefix=" ECM_IP_ADDR_DOT_FMT "\n",
				i, ip_addr, ECM_IP_ADDR_TO_DOT(mask_addr));
		bytes += len;
		DEBUG_TRACE("ipv4_ippt[%u] ip=%s, prefix=%u\n", i, ip_addr, ippt[i].prefix);
	}

	len = scnprintf(read_buf + bytes, ECM_SDX_STATS_LAN_PREFIX_MSG_SIZE - bytes,
			"ipv6 count=%u\n", v6_count);
	bytes += len;
	for (i = 0; i < v6_count; i++) {
		ecm_ip_addr_to_string(ip_addr, v6[i].ip_addr);
		len = scnprintf(read_buf + bytes, ECM_SDX_STATS_LAN_PREFIX_MSG_SIZE - bytes,
				"ipv6[%u] ip_addr=%s prefix=%u\n",
				i, ip_addr, v6[i].prefix);
		bytes += len;
		DEBUG_TRACE("ipv6[%u] ip=%s, prefix=%u\n", i, ip_addr, v6[i].prefix);
	}

	bytes = memory_read_from_buffer(buffer, *lenp, ppos, read_buf, bytes);
	*lenp = bytes;

	kfree(read_buf);
	return 0;
}

/*
 * ecm_sdx_stats_parse_ipv4_prefix()
 *	Parse "<ip> <dotted mask>" from the token stream.
 */
static int ecm_sdx_stats_parse_ipv4_prefix(char **buf, ip_addr_t ip_addr, uint32_t *subnet)
{
	ip_addr_t tmp_subnet;
	char *token;

	token = strsep(buf, " ");
	if(!token || !ecm_string_to_ip_addr(ip_addr, token)) {
		DEBUG_ERROR("null token or invalid ip passed \n");
		return -EINVAL;
	}

	token = strsep(buf, " ");
	if(!token || !ecm_string_to_ip_addr(tmp_subnet, token)) {
		DEBUG_ERROR("null token or invalid ip passed \n");
		return -EINVAL;
	}

	*subnet = *tmp_subnet;
	return 0;
}

/*
 * ecm_sdx_stats_parse_ipv6_prefix()
 *	Parse "<prefix>/<cidr len>" from the token stream.
 */
static int ecm_sdx_stats_parse_ipv6_prefix(char **buf, ip_addr_t ip_addr, uint8_t *prefix)
{
	int mask_value;
	char *token;

	token = strsep(buf, "/");
	if(!token || !ecm_string_to_ip_addr(ip_addr, token)) {
		DEBUG_ERROR("null token or invalid ip passed \n");
		return -EINVAL;
	}

	token = strsep(buf, " ");
	if(!token || sscanf(token, "%d", &mask_value) != 1) {
		DEBUG_ERROR("error in parsing token");
		return -EINVAL;
	}

	if (mask_value < 0 || mask_value > 128) {
		DEBUG_ERROR("invalid ipv6 prefix length=%d\n", mask_value);
		return -EINVAL;
	}

	*prefix = (uint8_t)mask_value;
	return 0;
}

/*
 * ecm_sdx_stats_lan_prefix_handler_write()
 *	Proc handler function for packet_stats_lan_subnet write operation.
 *
 * Writes accumulate into the arrays, up to ECM_SDX_STATS_MAX_LAN_PREFIX entries
 * per array, rather than replacing a single entry. A duplicate add is a no-op.
 */
int ecm_sdx_stats_lan_prefix_handler_write(void *buffer, size_t *lenp)
{
	char *buf;
	char *pfree;
	char *token;
	int count;
	int ret;
	ip_addr_t ip_addr;
	uint32_t subnet;
	uint8_t v6_prefix;

	count = *lenp;
	buf = kzalloc(ECM_SDX_STATS_MSG_SIZE * sizeof(char), GFP_KERNEL);
	if (!buf) {
		 DEBUG_ERROR("buf creation failed");
		 return -ENOMEM;
	}

	pfree = buf;
	memcpy(buf, buffer, count);
	DEBUG_TRACE("lan_prefix buf=%s", buf);

	token = strsep(&buf, " ");
	if(!token) {
		DEBUG_ERROR("Null token passed\n");
		goto fail;
	}

	if (!strncmp(token, "ipv4", 4)) {
		DEBUG_TRACE("add ipv4 lan subnet to db\n");
		if (ecm_sdx_stats_parse_ipv4_prefix(&buf, ip_addr, &subnet)) {
			goto fail;
		}

		if (ecm_sdx_stats_ipv4_prefix_add(ip_addr, subnet, false)) {
			goto fail_nospc;
		}
	} else if (!strncmp(token, "ipv6", 4)) {
		DEBUG_TRACE("add ipv6 lan subnet to db\n");
		if (ecm_sdx_stats_parse_ipv6_prefix(&buf, ip_addr, &v6_prefix)) {
			goto fail;
		}

		if (ecm_sdx_stats_ipv6_prefix_add(ip_addr, v6_prefix)) {
			goto fail_nospc;
		}
	} else if (!strncmp(token, "ippt", 4)) {
		DEBUG_TRACE ("add ippt lan subnet to db\n");
		if (ecm_sdx_stats_parse_ipv4_prefix(&buf, ip_addr, &subnet)) {
			goto fail;
		}

		if (ecm_sdx_stats_ipv4_prefix_add(ip_addr, subnet, true)) {
			goto fail_nospc;
		}
	} else if (!strncmp(token, "del", 3)) {
		token = strsep(&buf, " ");
		if(!token) {
			DEBUG_ERROR("Null token passed\n");
			goto fail;
		}

		if (!strncmp(token, "ipv4", 4)) {
			if (ecm_sdx_stats_parse_ipv4_prefix(&buf, ip_addr, &subnet)) {
				goto fail;
			}

			ret = ecm_sdx_stats_ipv4_prefix_del(ip_addr, subnet, false);
		} else if (!strncmp(token, "ippt", 4)) {
			if (ecm_sdx_stats_parse_ipv4_prefix(&buf, ip_addr, &subnet)) {
				goto fail;
			}

			ret = ecm_sdx_stats_ipv4_prefix_del(ip_addr, subnet, true);
		} else if (!strncmp(token, "ipv6", 4)) {
			if (ecm_sdx_stats_parse_ipv6_prefix(&buf, ip_addr, &v6_prefix)) {
				goto fail;
			}

			ret = ecm_sdx_stats_ipv6_prefix_del(ip_addr, v6_prefix);
		} else {
			DEBUG_ERROR("Invalid ip type passed to del \n");
			goto fail;
		}

		if (ret) {
			DEBUG_WARN("prefix to delete not found\n");
			kfree(pfree);
			return -ENOENT;
		}
	} else if (!strncmp(token, "flush", 5)) {
		token = strsep(&buf, " ");

		/*
		 * A bare flush, possibly with trailing whitespace, clears every array.
		 */
		if (!token || *token == '\0' || *token == '\n') {
			ecm_sdx_stats_prefix_flush(ECM_SDX_STATS_PREFIX_TYPE_MAX);
		} else if (!strncmp(token, "ipv4", 4)) {
			ecm_sdx_stats_prefix_flush(ECM_SDX_STATS_PREFIX_TYPE_V4);
		} else if (!strncmp(token, "ipv6", 4)) {
			ecm_sdx_stats_prefix_flush(ECM_SDX_STATS_PREFIX_TYPE_V6);
		} else if (!strncmp(token, "ippt", 4)) {
			ecm_sdx_stats_prefix_flush(ECM_SDX_STATS_PREFIX_TYPE_IPPT_V4);
		} else {
			DEBUG_ERROR("Invalid ip type passed to flush \n");
			goto fail;
		}
	} else {
		DEBUG_ERROR("Invalid command passed \n");
		goto fail;
	}

	kfree(pfree);
	return 0;
fail_nospc:
	kfree(pfree);
	return -ENOSPC;
fail:
	kfree(pfree);
	return -EINVAL;
}

/*
 * ecm_sdx_stats_init()
 *	Init function for ecm_stats.
 */
int ecm_sdx_stats_init(struct dentry *dentry)
{
	printk(KERN_INFO "ecm_sdx_stats_init\n");

	ecm_sdx_stats_instance = (struct ecm_sdx_stats_info_instance *)
	                kzalloc(sizeof(struct ecm_sdx_stats_info_instance), GFP_KERNEL);
	if (unlikely(!ecm_sdx_stats_instance)) {
		DEBUG_ERROR("Failed to allocate memory for packet_instance node\n");
		return -ENOMEM;
	}

	/*
	 * No backhaul configured until userspace writes bh_type.
	 */
	ecm_sdx_stats_instance->packet_stats_iface_type = ECM_DB_IFACE_TYPE_COUNT;

	hash_init(ecm_sdx_stats_htable);

	return 0;
}

/*
 * ecm_sdx_stats_exit()
 *	Exit function for ecm_stats.
 */
void ecm_sdx_stats_exit(void)
{
	printk(KERN_INFO "ecm_sdx_stats_exit\n");

	if(ecm_sdx_stats_instance) {
		kfree(ecm_sdx_stats_instance);
	}
}
