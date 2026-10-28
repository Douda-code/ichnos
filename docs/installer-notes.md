# Installer notes

- Download Sysmon from Microsoft and verify its digital signature before running it.
- Ship a version-pinned, reviewed config; never pull "latest" at install time.
- Detect an existing Sysmon install and do not overwrite its config.
- Needs admin; request elevation clearly and only for install.
- Clean uninstall only removes Sysmon if Ichnos installed it.
- Check Sysinternals licensing before commercial distribution.
- Tell the user plainly what is installed and what it records.
- Alternatives and fallbacks: native Windows logs collector, ETW, retroactive artifacts (Zone.Identifier, Prefetch, Amcache, browser history, uninstall registry keys), and Defender operational log.

## Later work

- This file is for future implementation work only; nothing here is built yet.

## Collection configuration needs

- VERIFIED (data): the stock Sysmon config used in the lab missed browser network activity. “Log everything” produced about 35 network events in one minute of browsing and queue overflow occurred during lab setup. TODO (author): ship a reviewed, version-pinned Ichnos config, likely including browsers and programs in user-writable folders. UNVERIFIED: the exact rule set; test it in the lab.
- TODO (author): record the active Sysmon config hash with every collection run.
- VERIFIED (data): the lab Sysmon log used a 64 MB circular cap. TODO (author): set the log size deliberately and document the time span it covers.
- TODO (author): enable and document PowerShell script-block logging and audit policies needed by future PowerShell and Security-log collectors.
