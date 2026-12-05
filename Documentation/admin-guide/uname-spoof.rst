.. SPDX-License-Identifier: GPL-2.0-only

Per-process kernel identity overrides
====================================

CONFIG_UNAME_SPOOF builds a compatibility view of the kernel identity for
selected processes. Other processes retain the original identity. The driver
does not alter the UTS namespace, global boot banner, kernel version code,
compiler identity, module vermagic, or symbol CRCs.

Process rules
-------------

CONFIG_UNAME_SPOOF_TARGETS is a comma-separated list of up to 16 rules. Each
rule occupies at most 127 bytes, including an optional trailing ``*``. The
runtime ``targets`` file instead takes one rule per line.

Names without ``*`` match exactly. A name containing a dot also matches a
colon-delimited service suffix: ``com.example.app`` matches
``com.example.app:worker``, but not ``com.example.application``. A trailing
``*`` explicitly requests prefix matching. Names may contain ASCII letters,
digits, dots, underscores, hyphens, and colons. Empty lists match no process;
empty entries and a standalone ``*`` are rejected.

The driver checks task comm and argv[0], then up to three parents. Only rules
containing a dot are considered for parents. A ``zygote64`` rule therefore
selects zygote itself, without automatically selecting every descendant.
Task names and argv are mutable: this mechanism is not an authorization
boundary, nor does it verify a package signature or caller identity.

Selecting zygote can affect an identity cached by its runtime and inherited
by non-target children. Changing sysfs values cannot invalidate an existing
runtime cache. Compare fresh boots when testing zygote rules. Settings and
device-information applications are not selected unless their process name
or an eligible ancestor matches a rule.

Configuration
-------------

All options default to disabled or empty, except the three boot-view strings.
The arm64 gki_defconfig enables the following product profile::

  CONFIG_UNAME_SPOOF=y
  CONFIG_UNAME_SPOOF_RELEASE="5.10.236-android12-9-00003-gfb24cf99ad97-ab14313284"
  CONFIG_UNAME_SPOOF_VERSION="#1 SMP PREEMPT Tue Oct 21 03:03:12 UTC 2025"
  CONFIG_UNAME_SPOOF_TARGETS="com.google.android.gms.unstable,com.google.android.apps.messaging,com.google.android.apps.walletnfcrel,zygote64"
  CONFIG_UNAME_SPOOF_PROC=y
  CONFIG_UNAME_SPOOF_BUILD_USER="user"
  CONFIG_UNAME_SPOOF_BUILD_HOST="host"
  CONFIG_UNAME_SPOOF_BOOT_VIEW=y
  CONFIG_UNAME_SPOOF_BOOT_VERIFIED_STATE="green"
  CONFIG_UNAME_SPOOF_BOOT_FLASH_LOCKED="1"
  CONFIG_UNAME_SPOOF_BOOT_DEVICE_STATE="locked"

These release and version strings are a compatibility profile, not a claim
that the running code is that build. The builder strings are the literal
pair ``user@host``. Other products can use their own profile.

``CONFIG_UNAME_SPOOF``
  Boolean, built-in only. Adds the process selector and uname overrides.
  The initial policy is published by an early initcall, before userspace.

``CONFIG_UNAME_SPOOF_RELEASE``
  Override for uname -r, up to 64 printable non-space ASCII bytes.

``CONFIG_UNAME_SPOOF_VERSION``
  Override for uname -v, up to 64 printable ASCII bytes, including spaces.
  Release and version must both be configured or both be empty. Both empty
  start the driver disabled. Length and initial pairing are checked at
  compile time; invalid characters cause initialization to fail explicitly.

``CONFIG_UNAME_SPOOF_TARGETS``
  Initial process rules as described above. An empty list selects nobody.
  Invalid initial rules cause initialization to fail.

``CONFIG_UNAME_SPOOF_PROC``
  Requires PROC_FS. Applies the same selector to /proc/version, and to
  /proc/sys/kernel/osrelease and /proc/sys/kernel/version when PROC_SYSCTL
  is enabled. Hostname and domainname retain their original behavior.

``CONFIG_UNAME_SPOOF_BUILD_USER`` and ``CONFIG_UNAME_SPOOF_BUILD_HOST``
  Require UNAME_SPOOF_PROC. Override the two builder fields in /proc/version
  for targets. Each field permits up to 64 printable non-space ASCII bytes.
  Both empty retain the real builder; both configured select the override.
  The compiler field always describes the actual build compiler.

``CONFIG_UNAME_SPOOF_BOOT_VIEW``
  Requires PROC_FS. Selects a separate, pre-rendered /proc/cmdline view and,
  when BOOT_CONFIG is enabled, a separate /proc/bootconfig view. Only existing
  keys are replaced. Other tokens, separators, and command-line quoting are
  retained. Tokens after a standalone ``--`` are left unchanged.

``CONFIG_UNAME_SPOOF_BOOT_VERIFIED_STATE``
  Replaces androidboot.verifiedbootstate. Default green. Accepts green,
  yellow, orange, or red.

``CONFIG_UNAME_SPOOF_BOOT_FLASH_LOCKED``
  Replaces androidboot.flash.locked. Default 1. Accepts 0 or 1.

``CONFIG_UNAME_SPOOF_BOOT_DEVICE_STATE``
  Replaces androidboot.vbmeta.device_state. Default locked. Accepts locked
  or unlocked and must agree with flash.locked. Green and yellow require
  locked, orange requires unlocked, and red permits either combination.
  An invalid tuple causes policy initialization to fail.

Boot views do not modify saved_command_line, the parsed XBC tree, actual
verified boot, or the bootloader lock state. Failure to prepare an enabled
boot view returns an initialization error rather than exposing a partial view.

SYSFS is optional: without it the initial policy still works, but there is
no runtime interface. PROC_SYSCTL and BOOT_CONFIG are optional independently.
The driver does not enable COMPAT, UTS_NS, debugfs, or disable localversion.

Runtime interface
-----------------

With SYSFS enabled, /sys/kernel/uname_spoof contains ``enabled``, ``release``,
``version``, and ``targets``. The ``build_user`` and ``build_host`` files are
present only with UNAME_SPOOF_PROC. All nodes have mode 0600; writes also
require CAP_SYS_ADMIN in the initial user namespace. See
Documentation/ABI/testing/sysfs-kernel-uname-spoof for their formats.

Each write validates and publishes a new reference-counted policy. Readers
hold one immutable policy across process selection and copying its identity.
The driver does not hold an RCU read-side lock while reading another task's
address space. A failed write preserves the previous policy.

Multiple sysfs writes are separate transactions. For coordinated changes::

  echo 0 > /sys/kernel/uname_spoof/enabled
  printf '%s\n' 'replacement-release' > /sys/kernel/uname_spoof/release
  printf '%s\n' '#1 replacement build' > /sys/kernel/uname_spoof/version
  printf '%s\n' 'user' > /sys/kernel/uname_spoof/build_user
  printf '%s\n' 'host' > /sys/kernel/uname_spoof/build_host
  printf '%s\n' 'com.example.app' > /sys/kernel/uname_spoof/targets
  echo 1 > /sys/kernel/uname_spoof/enabled

Changes are not persistent across reboot. Boot-view strings require a new
build; there are no runtime nodes for them. Disabling ``enabled`` bypasses
all views. Enabling requires release and version, and a complete builder pair
when either builder field is set. An empty target list remains valid.

Read and cache semantics
-----------------------

The current reader is selected when a procfs show callback renders its
output. Normal seq_file buffering still applies: passing an already-read
descriptor to another process can pass cached bytes. Reopen the file for a
fresh view. Separate reads, sysctl offsets, and seq_file regeneration can
observe different policies if the administrator updates them concurrently.
There is no cross-file transaction and no attempt to erase copied data or
invalidate runtime caches. Do not use the views as an access-control boundary.

Validation
----------

Compare a selected process, a selected process's shell child, and an unrelated
process using raw uname and the procfs files above. Verify that non-target
output and the global boot banner remain unchanged. Check package-prefix
collisions, named services, explicit wildcards, parent-depth limits, exec,
exit, partial reads, descriptor passing, and concurrent policy replacement.

Test invalid strings and rules without replacing the active policy. Test
SYSFS, PROC_FS, PROC_SYSCTL, BOOT_CONFIG, and all feature options independently.
Check the architecture's legacy uname and personality paths, and verify
vendor-module compatibility without bypassing vermagic or KMI checks.
