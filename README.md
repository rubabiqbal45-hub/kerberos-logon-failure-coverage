# Kerberos Domain Logon-Failure Coverage

Detection content for a gap I found while attacking my own lab: **monitoring Event ID 4625 alone misses most domain logon failures.**

## The gap

On a workstation, a wrong password produces `4625` and everyone monitors it.

On a **domain controller**, a wrong password for a domain account usually produces no `4625` at all. It produces:

| Event | Meaning | Where it lands |
|---|---|---|
| `4771` | Kerberos pre-authentication failed | Domain controller |
| `4768` | TGT requested — logged with a **non-zero Status** when pre-auth fails | Domain controller |
| `4625` | Logon failure, NTLM or interactive | The target host, not necessarily the DC |

So a spray against domain accounts is visible in `4771` and `4768`, and nearly invisible in `4625`.

I confirmed this in my lab: spraying ten domain accounts produced a wall of `4771` events and a handful of `4625`, all of which came from an NTLM fallback path rather than Kerberos.

**Consequence:** a SOC dashboard built on `4625` shows a calm, quiet domain while a password spray runs against it.

## What's here

```
sigma/
  kerberos_preauth_failure_4771.yml    single-event detection
  kerberos_tgt_failure_4768.yml        single-event detection
  domain_password_spray.yml            correlation: many accounts, one source
splunk/
  domain_logon_failure_coverage.spl    proves the blind spot exists
  domain_password_spray.spl            alerting search
wazuh/
  local_rules_kerberos.xml             Wazuh custom rules (100710-100712)
```

## Why the correlation rule matters

`4771` on its own is noise. A user fat-fingers a password three times a day and every one of those is a `4771`. What separates an attack from a typo is not the event, it's the **pattern**: many distinct accounts, one source, short window.

That's why the spray detection is a `value_count` correlation over `TargetUserName`, grouped by `IpAddress`, threshold 10 in 15 minutes — not a filter on the event itself.

## Testing procedure

1. On the domain controller, confirm auditing is on: *Account Logon → Audit Kerberos Authentication Service → Success and Failure*.
2. From a domain-joined host, spray 10+ valid usernames with a single wrong password (one attempt each, so no account locks out).
3. Run `domain_logon_failure_coverage.spl`. Expect a `4771` spike and little or nothing in `4625`.
4. Run `domain_password_spray.spl`. Expect one row: `src_ip` = your test host, `distinct_accounts` ≥ 10.
5. Deploy `local_rules_kerberos.xml` to the Wazuh manager and repeat. Expect alerts on `100710` (each failure) and `100712` (the spray).

## Tuning notes

- **Threshold.** 10 distinct accounts in 15 minutes is deliberately sensitive. Raise it in environments with shared NAT egress, where many legitimate users resolve to one address.
- **Source-IP rotation.** Grouping by `IpAddress` misses distributed spraying, where each attempt comes from a different address. Pair it with a per-account variant: same account, many sources.
- **Machine accounts.** Filter `*$`. Healthy domains generate constant machine-account Kerberos noise and it will bury the signal.
- **Clock skew.** `4768` with Status `0x25` is usually a host with drifted time, not an attack. Worth a separate low-severity rule so it doesn't inflate the spray count.

## Limitations

- Tested in a three-node lab, not production. The false-positive profile in a real domain — stale service account passwords, scheduled tasks, VPN concentrators — will be richer than anything a lab produces.
- Kerberos-only. Environments still authenticating over NTLM will show a different split.
- These rules detect the *attempt*, not the *success*. Pair with `4624` logon-type 3 success events and a `4768` success baseline to find the account that eventually got in.

## References

- [Event 4771](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4771)
- [Event 4768](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4768)
- [ATT&CK T1110.003 — Password Spraying](https://attack.mitre.org/techniques/T1110/003/)
