WORDPRESS SENTINEL 0.26.17

BACK UP YOUR SITE FIRST, IF AT ALL POSSIBLE. Keep the backup away from the website.

Sentinel scans a WordPress site and its database for signs of compromise over
SSH, and can move reviewed files into a private quarantine. It uses only the
Python standard library, plus PHP CLI for database checks. It never loads
WordPress and never runs site code.

Scanning does not change website files or database records. Changes require
explicit review and --apply; preview is the default.

This release helps you triage a site. A report
with no findings does not mean no malware. Private stores do not isolate evidence
from an attacker running as the hosting account, so keep independent off-account
backups, and keep tools and evidence outside every public document root.

WHERE TO START

  INSTALL.txt             Install on a host and run your first scan.
  REMOTE.txt              Run from your own computer and keep evidence off the host.
  APP.txt                 Scan, quarantine and clean copies from a window (prototype).
  ACCOUNT.txt             Find and scan every WordPress install on an account.
  MONITORING.txt          Scheduled checks, email and webhook alerts, old report cleanup.
  RULES.txt               What the scanner looks for and how to read findings.
  QUARANTINE.txt          Move reviewed files aside, and restore them.
  BATCH-QUARANTINE.txt    Move hundreds of reviewed files from one checked plan, and undo it.
  CLEAN-REPLACEMENT.txt   Swap changed core, plugin and theme files for clean copies, and undo it.
  MANAGEMENT.txt          Report history, review notes and inventories.
  FILE-INVENTORY.txt      Compare file hashes between scans, and build a timeline.
  VULNERABILITIES.txt     Find the way in: check installed versions for known vulnerabilities.
  CHECKLIST.txt           Post-incident checklist: salts, passwords, sessions, caches, reinfection.
  PERSISTENCE.txt         Startup files and account crontab.
  DATABASE-CONTENT.txt    Replace one post's content, with a guarded restore.
  DATABASE-INVENTORY.txt  Offline check of database backups.
  DATABASE-VERIFY.txt     Check a recorded database operation against live data.
  PACKAGE-CHECK.txt       Confirm an upload matches the release.

WHAT IS NEW IN 0.26.17

- Each file counts once per priority in the report, even when it is watched
  and triggers several rules. The individual matches are retained.
- The Imunify check recognises a WPINC guard followed by a literal JSON return.
- Rule pack 2026.12.25.4 looks for a combination of content indicators in
  must-use plugins. See RULES.txt for scope and limitations.

WHAT IS NEW IN 0.26.16

- Use scan --watch-file or file-summary to follow up on a host warning.
  See RULES.txt. Neither command executes the selected PHP file.
- New or changed hidden PHP files move to High against a trusted baseline.
  Comparisons show old and new sizes when available. Large startup entries
  now show exact byte counts and binary units (1 KiB = 1,024 bytes).
- Two specific rules can move to Info in recognised Imunify data wrappers.
  The rules file is still scanned on every run.

WHAT IS NEW IN 0.26.15

- sentinelctl init and scan accept a backup containing only wp-content.
  Use sentinelctl.py --version to check which release is running.
- Empty PHP files under nested mu-plugins folders get a finding, including
  in desktop comparisons of saved inventories.
- Bulk plugin and theme changes are grouped in comparison reports. Click a
  folder to expand it. See RULES.txt for the limits and complete JSON export.
- New rules check for decoded or request-derived values used as function
  names. Boolean checks in library code have narrower matching.

WHAT IS NEW IN 0.26.14

- Choose Baseline in the desktop app to compare two saved scans offline.
  See APP.txt for details. The original evidence stays unchanged.

WHAT IS NEW IN 0.26.13

- Compare backup scans with --baseline. The report now includes other file types
  alongside PHP and configuration files. See RULES.txt for a two-scan example.
- New or changed must-use plugins get high priority even when emptied. A short
  PHP comment no longer hides code between two comments.
- Partial backups no longer use a parent folder's wp-config.php. File scans
  reuse metadata and compute each file's SHA-256 at most once in the file pass.

WHAT IS NEW IN 0.26.12

- Fewer false alarms in common PHP libraries, including Brick\Math, Symfony, Laravel
  and Doctrine. The patterns are narrower; no library is trusted by name.
- PHP files in mu-plugins now rank medium, or high when they are unusually large or look
  packed. Empty PHP files there are flagged. See PERSISTENCE.txt.
- --baseline compares a scan with an earlier scan of a clean copy, sets aside findings
  already there, and lists all new or changed PHP. See RULES.txt.
- An unpacked backup with only wp-content can be scanned.
- Pattern matching is faster.
- A PHP file with code after a one-line comment and closing tag is no longer mistaken
  for an empty placeholder.

WHAT IS NEW IN 0.26.0

- Save and load named site configurations in both desktop editions.
- Use Schedule > Daily scan to set up checks and optional email or webhook alerts.
- Use Reviews / mark safe to export or import exact-content review decisions.
- Open reports in a browser or copy the path. Timeline groups writes by plugin
  and theme and lists observed version changes between remote scans.
- Windows now packages and tests the files required for certificate-verified HTTPS.

WHAT IS NEW IN 0.25

- A window for people who would rather not type commands: sentinel-app.py fills in
  the SSH details, tests the connection, scans and opens the results. See APP.txt.
- Quarantine from your own computer: sentinel-remote.py quarantine-plan, quarantine and
  restore move a scan's files out of the website and put them back, with nothing left
  installed on the host. The app has a Quarantine window for the same, where Move and
  Put back only unlock after checking that exact list. Tested on a real SiteGround
  account. See REMOTE.txt and APP.txt.
- Reviews from your own computer: sentinel-remote.py review, and a Reviews window in the
  app, record that you checked a finding and it is harmless. It is then counted apart
  in the report and left out of lists, until the file changes.
- For scans from your own computer, the report page is now built on your computer from
  the sealed report, with reviews applied. It no longer shows hosted-install commands,
  which do not apply there.
- Clean copies from your own computer: sentinel-remote.py replace-plan, replace and
  replace-undo swap changed core, plugin and theme files for verified copies from
  WordPress.org, and change them back. The app has a Clean copies window for the same.
- Scans from your own computer read the site's language edition, such as en_GB, for
  --core. Before, every site was compared with en_US, so wp-includes/version.php on a
  non-US site was reported as changed when it was not.
- Quarantine and clean copies lists now also name the database findings they leave
  out, since they change files only.
- Database fixes from your own computer: sentinel-remote.py db-plan, db-fix and db-undo
  remove chosen pieces of flagged code (scripts, hidden iframes, PHP blocks) from
  database entries, keep each original and can put it back. The app has a Database
  fixes window for the same. See REMOTE.txt and APP.txt.
- Database findings explained: the report and the app's Reviews window say where each
  is in plain words, and where each stored script loads from, naming well-known
  services and flagging unrecognised addresses and tell-tale malware tricks. Database
  findings can be marked as reviewed, like files.
- Hosts that name the home folder through a symlink, as SiteGround does, now work.
- A copy back from the host that is cut off part way is tried once more, and a second
  failure gives a plain message instead of a crash.
- verify lists run folders no chain covers, and also checks earlier chains kept as
  chain-NAME.json. These are reported as gaps, not problems.
- Started from an administrator window on Windows, the app and sentinel-remote.py warn
  that reports would open as blank pages. REMOTE.txt shows how to unlock them.

WHAT IS NEW IN 0.24

- Find the way in: installed core, plugin and theme versions are checked against the
  Wordfence Intelligence vulnerability feed, with the version that fixes each one.
  Needs a free API key. Every report now lists the installed versions. See
  VULNERABILITIES.txt.
- Post-incident checklist, built from a scan: closing the way in, rotating salts and
  passwords, ending sessions, clearing caches and watching for reinfection. See
  CHECKLIST.txt.
- File inventories record permissions, owners and dates. A new timeline shows
  activity by day, bulk changes and unusual files, and file-changes lists permission
  and owner changes. See FILE-INVENTORY.txt.
- sentinel-remote.py on Linux and Mac stops after 30 seconds on a port that does
  not answer as SSH. On Windows, where that setting delays every connection, it is
  no longer used.

WHAT IS NEW IN 0.23

- A flagged file that matches its official copy now drops to info, marked "Verified
  official", when --core, --plugins or --themes runs.
- The rule for remote includes no longer fires on plain text in comments.
- MIT licence added. Self-test commands, which relied on programs not in this package,
  have been removed.

WHAT IS NEW IN 0.22

- replace-plan fetches verified clean copies of core, plugin and theme files named in a
  report. replace-apply swaps them in after backing up the originals, and replace-undo
  puts the originals back.
- --themes compares themes with their WordPress.org copies when scanning. It also works
  with sentinel-remote.py.
- Files named with unusual line separators no longer break a batch plan.

WHAT IS NEW IN 0.21

- batch-plan turns a report into a list of files to quarantine, which you can check
  and edit. Files WordPress needs are left out unless you ask for them.
- batch-quarantine applies that exact list, in stages if you like. If it is
  interrupted, running it again carries on.
- batch-restore undoes all of it, or only the files you choose.

WHAT IS NEW IN 0.20

- sentinel-remote.py discover lists every WordPress install on the account.
- sentinel-remote.py scan-all scans each one, with an account summary page and one
  combined alert. It also reports installs that appear or disappear.
- Nested installs are scanned once, as their own site.

WHAT IS NEW IN 0.19

- Alerts by email or webhook, only for new or changed findings, new coverage gaps and
  failed runs. A failed delivery is tried again on the next run.
- Database checks can run without a prompt: --db-from-wp-config or --db-credentials.
- --unattended for scheduled runs from your own computer.
- prune and --prune-keep remove older reports. Preview first; nothing is removed
  unless you ask.
- DB_HOST values with a port or socket now work, when prompted as well.

WHAT IS NEW IN 0.18

Detection
- Rules now live in rules.json, about eight times as many file rules as before.
- wp-config.php and .env files are now scanned in memory. Their contents are never
  saved. Files merely named like them are no longer skipped.
- New location checks: PHP in uploads whatever it contains, unknown PHP in the site
  root, double extensions, hidden PHP, and symlinks leaving the site.
- Oversized files are noted, and both ends are checked.
- Database checks now cover comments, commentmeta, termmeta and multisite subsites,
  plus site URLs, active plugins, cron hooks, admin accounts, triggers and events.

Reports
- report.html is sorted by priority and filterable, and shows finding numbers,
  hashes, database context and ready-to-copy preview commands.
- --fail-on makes a scan exit 4 when findings reach a chosen priority.
- --core-version auto reads the installed version.

Fixes
- A skipped folder now only affects comparisons inside that folder.
- A damaged report no longer stops "summary".
- "changes" no longer stops on repeated findings for one file.
- Plugin checksums with several accepted values are understood.
- file-restore now checks --sha256 when it is given.
- Reference folder names may contain dots.
- --db-row-limit, --db-value-limit, --max-files and --php work through sentinelctl.
- Database helpers retry with only mysqli loaded if php -n leaves it unavailable.

Finding numbers now follow priority order in new reports. Existing reports and
review notes keep working. An earlier inventory's excluded configuration files show
as "unknown" the first time they are compared with a new one.
