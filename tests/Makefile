CC ?= cc
CFLAGS := -std=c11 -Wall -Wextra -Werror -g -I../exploit/kaihen
KH := ../exploit/kaihen
TESTS := $(patsubst %.c,%,$(wildcard test_*.c))

all: $(TESTS)

test_report: test_report.c $(KH)/report.c $(KH)/stage.c $(KH)/state.c $(KH)/report.h $(KH)/stage.h $(KH)/state.h
	$(CC) $(CFLAGS) -o $@ test_report.c $(KH)/report.c $(KH)/stage.c $(KH)/state.c

test_fs_client: test_fs_client.c $(KH)/fs_client.c $(KH)/plan.c $(KH)/cmif.c $(KH)/fs_client.h $(KH)/plan.h $(KH)/cmif.h
	$(CC) $(CFLAGS) -o $@ test_fs_client.c $(KH)/fs_client.c $(KH)/plan.c $(KH)/cmif.c

test_fs_transport: test_fs_transport.c $(KH)/fs_client.c $(KH)/plan.c $(KH)/cmif.c $(KH)/fs_client.h $(KH)/plan.h $(KH)/cmif.h
	$(CC) $(CFLAGS) -o $@ test_fs_transport.c $(KH)/fs_client.c $(KH)/plan.c $(KH)/cmif.c

test_exec: test_exec.c $(KH)/exec.c $(KH)/cmif.c $(KH)/domain.c $(KH)/exec.h $(KH)/cmif.h $(KH)/domain.h
	$(CC) $(CFLAGS) -o $@ test_exec.c $(KH)/exec.c $(KH)/cmif.c $(KH)/domain.c

test_app_session: test_app_session.c $(KH)/app_session.c $(KH)/exec.c $(KH)/cmif.c $(KH)/domain.c $(KH)/app_session.h $(KH)/exec.h
	$(CC) $(CFLAGS) -o $@ test_app_session.c $(KH)/app_session.c $(KH)/exec.c $(KH)/cmif.c $(KH)/domain.c

test_domain: test_domain.c $(KH)/domain.c $(KH)/cmif.c $(KH)/domain.h $(KH)/cmif.h
	$(CC) $(CFLAGS) -o $@ test_domain.c $(KH)/domain.c $(KH)/cmif.c

test_root_session: test_root_session.c $(KH)/root_session.c $(KH)/app_session.c $(KH)/exec.c $(KH)/cmif.c $(KH)/domain.c $(KH)/fs_client.c $(KH)/plan.c $(KH)/transport.c
	$(CC) $(CFLAGS) -o $@ test_root_session.c $(KH)/root_session.c $(KH)/app_session.c $(KH)/exec.c $(KH)/cmif.c $(KH)/domain.c $(KH)/fs_client.c $(KH)/plan.c $(KH)/transport.c

test_fs_root: test_fs_root.c $(KH)/fs_root.c $(KH)/app_session.c $(KH)/exec.c $(KH)/cmif.c $(KH)/domain.c $(KH)/fs_client.c $(KH)/plan.c
	$(CC) $(CFLAGS) -o $@ test_fs_root.c $(KH)/fs_root.c $(KH)/app_session.c $(KH)/exec.c $(KH)/cmif.c $(KH)/domain.c $(KH)/fs_client.c $(KH)/plan.c

test_memory_control: test_memory_control.c $(KH)/memory_control.c $(KH)/memory_plan.c $(KH)/cache_plan.c
	$(CC) $(CFLAGS) -o $@ test_memory_control.c $(KH)/memory_control.c $(KH)/memory_plan.c $(KH)/cache_plan.c

test_gap_probe: test_gap_probe.c $(KH)/gap_probe.c $(KH)/positive.c $(KH)/supervisor.c
	$(CC) $(CFLAGS) -o $@ test_gap_probe.c $(KH)/gap_probe.c $(KH)/positive.c $(KH)/supervisor.c

test_worker: test_worker.c $(KH)/worker.c $(KH)/local_release.c $(KH)/worker.h $(KH)/local_release.h
	$(CC) $(CFLAGS) -o $@ test_worker.c $(KH)/worker.c $(KH)/local_release.c

test_assembly_diag: test_assembly_diag.c $(KH)/assembly_diag.c $(KH)/assembly_diag.h
	$(CC) $(CFLAGS) -o $@ test_assembly_diag.c $(KH)/assembly_diag.c

test_local_release: test_local_release.c $(KH)/local_release.c $(KH)/worker.c $(KH)/local_release.h $(KH)/worker.h
	$(CC) $(CFLAGS) -o $@ test_local_release.c $(KH)/local_release.c $(KH)/worker.c

test_gate: test_gate.c $(KH)/gate.c $(KH)/worker.c $(KH)/local_release.c $(KH)/gate.h $(KH)/worker.h
	$(CC) $(CFLAGS) -o $@ test_gate.c $(KH)/gate.c $(KH)/worker.c $(KH)/local_release.c

test_worker_set: test_worker_set.c $(KH)/worker_set.c $(KH)/worker.c $(KH)/local_release.c $(KH)/worker_set.h $(KH)/worker.h
	$(CC) $(CFLAGS) -o $@ test_worker_set.c $(KH)/worker_set.c $(KH)/worker.c $(KH)/local_release.c

test_thread_bringup: test_thread_bringup.c $(KH)/thread_bringup.c $(KH)/worker.c $(KH)/local_release.c $(KH)/state.c $(KH)/thread_bringup.h $(KH)/worker.h
	$(CC) $(CFLAGS) -o $@ test_thread_bringup.c $(KH)/thread_bringup.c $(KH)/worker.c $(KH)/local_release.c $(KH)/state.c

test_manifest: test_manifest.c $(KH)/manifest.c $(KH)/manifest.h
	$(CC) $(CFLAGS) -o $@ test_manifest.c $(KH)/manifest.c

test_%: test_%.c $(KH)/%.c
	$(CC) $(CFLAGS) -o $@ $< $(KH)/$*.c

check: all
	@for t in $(TESTS); do ./$$t || exit 1; done
	python3 test_gen_sdk_header.py

clean:
	rm -f $(TESTS)

.PHONY: all check clean
