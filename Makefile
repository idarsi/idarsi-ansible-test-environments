SHELL := /usr/bin/env bash

ENVIRONMENT ?= all
PROFILE ?= all

.PHONY: help install uninstall setup-host setup-venv check-scripts check-python check-dependencies validate update-dependencies

help:
	@printf '%s\n' \
		'make install [PROFILE=all|podman|kvm] [ENVIRONMENT=all|ansible-min|ansible-current|ansible-next]' \
		'make setup-host PROFILE=podman|kvm|all' \
		'make setup-venv [ENVIRONMENT=ansible-min|ansible-current|ansible-next] (default: ansible-current)' \
		'make uninstall' \
		'make check-scripts' \
		'make check-python (isolated-run unit tests; no backends)' \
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

check-dependencies:
	scripts/check-dependencies

check-python:
	python3 -m unittest discover -s tests -p 'test_isolated*.py' -v

validate: check-scripts check-dependencies check-python

update-dependencies:
	scripts/update-dependencies
