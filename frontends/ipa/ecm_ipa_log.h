/*
 **************************************************************************
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 * SPDX-License-Identifier: ISC
 **************************************************************************
 */

#ifndef __ECM_IPA_LOG_H
#define __ECM_IPA_LOG_H

#include <linux/ipc_logging.h>
#include <linux/rcupdate.h>

/*
 * Published under RCU: destroyers null the pointer, synchronize_rcu(),
 * then destroy. Readers must snapshot under rcu_read_lock().
 */
extern void __rcu *log_buf;
extern void __rcu *log_buf_low;

/* dataipa EXPORT_SYMBOL; tees to /dev/diag_ipa. No stub: requires dataipa loaded. */
void ipa3_diag_log_write(u8 level, const char *fmt, ...) __printf(2, 3);

/* Mirrors ipa_diag_log_level in dataipa. */
#define ECM_IPA_DIAG_LVL_ERR  0
#define ECM_IPA_DIAG_LVL_INFO 1
#define ECM_IPA_DIAG_LVL_DBG  2
#define ECM_IPA_DIAG_LVL_LOW  3

#define DRV_NAME "ipa_fe"
#define IPA_FE_RATELIMIT_BURST 1

#define IPA_FE_IPC_LOGGING(buf, fmt, args...) \
	do { \
		if (buf) \
			ipc_log_string((buf), fmt, __func__, __LINE__, \
				## args); \
	} while (0)

#define IPAFEDBG(fmt, args...) \
	do { \
		void *_b, *_bl; \
		DEBUG_INFO(DRV_NAME fmt, ## args); \
		rcu_read_lock(); \
		_b = rcu_dereference(log_buf); \
		_bl = rcu_dereference(log_buf_low); \
		IPA_FE_IPC_LOGGING(_b, \
			DRV_NAME " %s:%d " fmt, ## args); \
		IPA_FE_IPC_LOGGING(_bl, \
			DRV_NAME " %s:%d " fmt, ## args); \
		rcu_read_unlock(); \
		ipa3_diag_log_write(ECM_IPA_DIAG_LVL_DBG, \
			DRV_NAME " %s:%d " fmt, __func__, __LINE__, ## args); \
	} while (0)

#define IPAFEDBG_LOW(fmt, args...) \
	do { \
		void *_bl; \
		DEBUG_TRACE(DRV_NAME fmt, ## args); \
		rcu_read_lock(); \
		_bl = rcu_dereference(log_buf_low); \
		if (_bl) { \
			IPA_FE_IPC_LOGGING(_bl, \
				DRV_NAME " %s:%d " fmt, ## args); \
			ipa3_diag_log_write(ECM_IPA_DIAG_LVL_LOW, \
				DRV_NAME " %s:%d " fmt, __func__, __LINE__, ## args); \
		} \
		rcu_read_unlock(); \
	} while (0)

#define IPAFEERR(fmt, args...) \
	do { \
		void *_b, *_bl; \
		DEBUG_ERROR(DRV_NAME fmt, ## args); \
		rcu_read_lock(); \
		_b = rcu_dereference(log_buf); \
		_bl = rcu_dereference(log_buf_low); \
		IPA_FE_IPC_LOGGING(_b, \
			DRV_NAME " %s:%d " fmt, ## args); \
		IPA_FE_IPC_LOGGING(_bl, \
			DRV_NAME " %s:%d " fmt, ## args); \
		rcu_read_unlock(); \
		ipa3_diag_log_write(ECM_IPA_DIAG_LVL_ERR, \
			DRV_NAME " %s:%d " fmt, __func__, __LINE__, ## args); \
	} while (0)

#define IPAFEERR_RL(fmt, args...) \
	do { \
		static DEFINE_RATELIMIT_STATE(_rl_state, \
				DEFAULT_RATELIMIT_INTERVAL, \
				IPA_FE_RATELIMIT_BURST); \
		if (__ratelimit(&_rl_state)) { \
			void *_b, *_bl; \
			DEBUG_ERROR(DRV_NAME fmt, ## args); \
			rcu_read_lock(); \
			_b = rcu_dereference(log_buf); \
			_bl = rcu_dereference(log_buf_low); \
			IPA_FE_IPC_LOGGING(_b, \
				DRV_NAME " %s:%d " fmt, ## args); \
			IPA_FE_IPC_LOGGING(_bl, \
				DRV_NAME " %s:%d " fmt, ## args); \
			rcu_read_unlock(); \
			ipa3_diag_log_write(ECM_IPA_DIAG_LVL_ERR, \
				DRV_NAME " %s:%d " fmt, __func__, __LINE__, ## args); \
		} \
	} while (0)

#define IPAFEWARN(fmt, args...) \
		do { \
			void *_b, *_bl; \
			DEBUG_WARN(DRV_NAME fmt, ## args); \
			rcu_read_lock(); \
			_b = rcu_dereference(log_buf); \
			_bl = rcu_dereference(log_buf_low); \
			IPA_FE_IPC_LOGGING(_b, \
				DRV_NAME " %s:%d " fmt, ## args); \
			IPA_FE_IPC_LOGGING(_bl, \
				DRV_NAME " %s:%d " fmt, ## args); \
			rcu_read_unlock(); \
			ipa3_diag_log_write(ECM_IPA_DIAG_LVL_INFO, \
				DRV_NAME " %s:%d " fmt, __func__, __LINE__, ## args); \
		} while (0)

#endif //__ECM_IPA_LOG_H
