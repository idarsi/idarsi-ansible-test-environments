# Contributing

Dependency changes affect the shared test environment. Update
`versions.yml`, run `scripts/update-dependencies`, and review all generated
requirements. Before submitting, run:

```bash
make validate
yamllint .
```

`make validate` retains shell/nested fixtures, dependency-pin checks, and full
local Python discovery (`make check-python` alone). The full suite includes
process, platform and installed-controller requirements; it is not the portable
CI gate. Use an existing approved pinned environment for those local checks.

GitHub Actions runs `yamllint .`, `make check-scripts-ci check-dependencies`, and
`make check-python-ci`. The shell CI target runs four mocked checker unit methods
and checks tracked Bash syntax with `bash -n`, never executing script bodies.
Full shell/controller, rendering, stub and process fixtures remain local-only.
The Python CI target explicitly selects seven portable
classes (initially 38 methods), using only stdlib, mocks, temporary files and
anonymous pipes, without installing Molecule or Ansible. Keep new CI selections free of
real child processes, network, native tools and backend requirements. All local
test files and full-discovery targets remain available; see [TESTING.md](TESTING.md)
for scope and limitations.

When changing Molecule or host dependencies, exercise a disposable role using
the affected Podman or KVM scenario. Do not add role-specific collections to
the shared environment; declare them in the role repository.
