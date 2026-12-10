SHELL := /usr/bin/env bash

ENVIRONMENT ?= all
PROFILE ?= all

# Portable CI allowlist: stdlib, mocks, temporary files and anonymous pipes only.
# Review each class's imports/fixtures before adding it; full local discovery stays below.
PYTHON_CI_TESTS := \
	test_isolated_logical_names.LogicalNamesTests \
	test_isolated_config_protocol.ConfigProtocolTests \
	test_isolated_progress_bridge.RegistryTests \
	test_isolated_progress_bridge.EnvironmentTests \
	test_isolated_direct_network_tail_plan.CheckpointDraftTests \
	test_isolated_rhsm_repos.NativeReportTests \
	test_isolated_guest_validation.WireTests

.PHONY: help install uninstall setup-host setup-venv check-scripts check-scripts-ci check-python check-python-ci check-dependencies validate update-dependencies

help:
	@printf '%s\n' \
		'make install [PROFILE=all|podman|kvm] [ENVIRONMENT=all|ansible-min|ansible-current|ansible-next]' \
		'make setup-host PROFILE=podman|kvm|all' \
		'make setup-venv [ENVIRONMENT=ansible-min|ansible-current|ansible-next] (default: ansible-current)' \
		'make uninstall' \
		'make check-scripts' \
		'make check-scripts-ci (tracked Bash syntax and checker unit tests)' \
		'make check-python (isolated-run unit tests; no backends)' \
		'make check-python-ci (portable in-process Python CI allowlist)' \
		'make check-dependencies' \
		'make validate'

install:
ifeq ($(ENVIRONMENT),all)
	./install.sh $(PROFILE)
else
	./install.sh $(PROFILE) $(ENVIRONMENT)
endif

uninstall:
	./uninstall.sh

setup-host:
	scripts/setup-host install $(PROFILE)

setup-venv:
	scripts/setup-venv $(if $(filter all,$(ENVIRONMENT)),ansible-current,$(ENVIRONMENT))

check-scripts:
	scripts/test-scripts
	tests/test-nested-kvm-renderer.sh

check-scripts-ci:
	python3 -m unittest discover -s tests -p 'test_shell_syntax.py' -v
	python3 scripts/check-shell-syntax.py

check-dependencies:
	scripts/check-dependencies

check-python:
	python3 -m unittest discover -s tests -p 'test_isolated*.py' -v

check-python-ci:
	PYTHONPATH=scripts:tests python3 -m unittest -v $(PYTHON_CI_TESTS)

validate: check-scripts check-dependencies check-python

update-dependencies:
	scripts/update-dependencies
