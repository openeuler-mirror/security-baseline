# security-baseline

System security hardening tool incubated by China Telecom Cloud (CTyunOS).
Improves overall system security by modifying configuration files and
optimizing system settings — account permissions, network settings, service
configuration, and more. Every hardening item supports backup-based
rollback.

> The primary documentation is [README.md](README.md) (Chinese). This file
> is a concise English overview.

## Highlights

- **192 hardening items**: 22 builtin + 170 extension items (89 DJB2.0 /
  GB/T 22239-2019 items, ID 340~428), all rollback-capable
- **Modular packaging (0.1.1-10+)**: 4 RPM sub-packages — base (core CLI),
  extra (extension items), improve (snapshot/schedule/alert/audit),
  site (web console); install only what you need, graceful degradation
  when a package is absent
- **Web console**: hardening items, snapshots, reports, policy editing,
  system administration, alert notifications, audit log — 114 REST API
  endpoints with token/cookie auth and CSRF protection
- **Alerting**: 3 channels (WeCom bot / webhook / custom script) x 10 rules
  (fix failed, high-severity check failed, integrity change, cert expiring,
  security updates, disk full, inode full, service failed, CPU high, mem high)
- **Reports**: HTML/JSON/XLSX/CSV export with HMAC-SHA256 tamper-evident
  signatures
- **Zero third-party runtime dependencies**; optional libraries degrade
  gracefully; 294 unit tests, 100% passing

## Quick Start

```bash
# Build RPMs (produces 4 sub-packages)
rpmbuild -ba security-baseline.spec

# Install what you need; site pulls in the full stack
yum install security-baseline-*.rpm

# Start the web console (requires security-baseline-site)
security-baseline --mode web
# Browse http://localhost:8080 (default user admin; random password is
# generated on first start and printed to the console)
```

## Repository Layout

```
security-baseline/   Python source (4 sub-packages + launcher)
tests/               294 unit tests (python3 tests/run_tests.py)
doc/                 Docs (deploy/manual/API/dev/FAQ + item examples)
systemd/             systemd units (daemon / check timer / schedule timer)
config/              Config templates (*.example)
security-baseline.spec / gen.sh / setup.py / Makefile   Build chain
```

See [doc/PACKAGING.md](doc/PACKAGING.md) for sub-package details and
[CHANGELOG.md](CHANGELOG.md) for release history.

## License

Apache License 2.0 — see [LICENSE](LICENSE).
