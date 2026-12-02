# Automated Compliance Monitoring

A simple rule-based compliance monitor (Python, standard library only).

## Run
    python compliance_monitor.py              # one scan + report
    python compliance_monitor.py --watch 30   # continuous monitoring, every 30s
    python compliance_monitor.py --history    # past scans

## Rules included
| ID   | Rule                                   | Severity |
|------|----------------------------------------|----------|
| R001 | Large transaction needs approval       | CRITICAL |
| R002 | Segregation of duties                  | HIGH     |
| R003 | KYC verification required              | HIGH     |
| R004 | Password older than 90 days            | MEDIUM   |
| R005 | After-hours access to sensitive system | MEDIUM   |
| R006 | Possible duplicate payment             | LOW      |

## Extend
Add a new class inheriting from `Rule`, implement `check(data)`, and append it
to `RULES`. Replace `load_data()` with your real data source.

Outputs: `compliance.db` (SQLite history) and `compliance_report.csv`.
