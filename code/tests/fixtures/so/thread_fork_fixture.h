// SPDX-License-Identifier: GPL-2.0-only
#ifndef DUCKEMU_THREAD_FORK_FIXTURE_H
#define DUCKEMU_THREAD_FORK_FIXTURE_H

// Fixed-width, all-64-bit ABI shared by the ARM64 fixture and host regression.
struct ThreadCommView {
    long long status_result, stat_result, comm_result;
    unsigned long long status_name[2], stat_name[2], comm_name[2];
    long long status_pid, status_tgid, stat_pid;
    long long stat_priority, stat_nice;
};
struct ThreadForkReport {
    unsigned long long tp, sp, local_address, pid, tid, pthread_tid, signal_mask;
    long long tls_before, errno_before, tls_after, errno_after;
    long long local_before, local_after, thread_count;
    long long inherited_priority, setpriority_result;
    long long name_before_result, name_set_result, name_after_result;
    unsigned long long name_before[2], name_after[2];
    struct ThreadCommView process_comm, thread_comm;
};
struct ThreadForkFixture {
    unsigned long long pthread_create_fn, pthread_join_fn, fork_fn;
    unsigned long long pthread_self_fn, pthread_gettid_fn, errno_fn, tls_get_fn, tls_set_fn;
    unsigned long long prctl_fn, execve_fn;
    unsigned long long exec_path, exec_argv0, exec_expected_comm, exec_expected_exe;
    unsigned long long main_tp, main_sp, main_mask, worker_tp, worker_sp;
    unsigned long long worker_local_address, worker_mask, main_mask_after;
    long long bad_tid_pid, fork_pid, wait_pid, wait_status, report_bytes;
    long long worker_tls_before, worker_tls_after, worker_errno_before, worker_errno_after;
    long long worker_local_after, main_tls_after, main_errno_after;
    long long create_result, join_result, worker_result;
    unsigned long long worker_tid;
    long long main_priority_set, worker_priority_initial, worker_priority_set;
    long long leader_priority_set, worker_priority_after, retired_priority;
    long long main_name_set_result, main_name_after_result;
    long long worker_name_initial_result, worker_name_set_result;
    long long worker_name_before_result, worker_name_after_result;
    unsigned long long main_name_after[2], worker_name_initial[2];
    unsigned long long worker_name_before[2], worker_name_after[2];
    struct ThreadCommView main_process_comm, main_thread_comm;
    struct ThreadCommView worker_process_comm, worker_thread_comm;
    struct ThreadForkReport child;
};
#endif
