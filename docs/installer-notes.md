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
