VMHWID - VMware hardware profile randomiser
v0.6 MAC and Preview correction - 2026-10-29
------------------------------------------
Manual MAC addresses use 00:50:56:00:00:00 through 00:50:56:3f:ff:ff.
Static mode removes generatedAddress and generatedAddressOffset instead of
generating another MAC. The host validator rejects an unsupported static MAC.

The GUI requires Preview before Apply and reuses exactly that plan. Changing
the VMX, selected items, or reuse options requires another Preview. Preview
validates its proposed values and shows deleted fields as (removed).
MAC/UUID no longer changes disk.EnableUUID. RAM-only changes only memSize.

40 host regression cases and 25 SelfTest checks pass. Real guest acceptance
is still pending. Reopen the GUI after this update; an already open window
continues using the previous code.

Realistic complete PC profiles are a requirement, not an implemented catalog.
Existing independent CPU/board/disk value pools are still prototypes. See
ROADMAP.md and docs\checkpoints\mac-and-preview-fix.md for acceptance rules.

Host safety stage 1 - 2026-10-29
-------------------------------
Apply and Restore now check the target VM through vmrun, VMware processes,
suspend state, and remaining locks. Unknown state blocks writes. The legacy
-Force switch does not bypass these checks. Start the HOST tool elevated if
Windows does not allow it to read a VMware process command line.

Folder mode now supports -DryRun and labels its rows planned. Combining
-DryRun with -TestBoot is rejected. Delete VM is temporarily disabled.

Backups and restores are SHA256-verified. Restore preserves a separate
pre-restore checkpoint. Boot checks wait for VMware Tools and request only
soft shutdown; an unconfirmed shutdown blocks VMX rollback. A successful
Tools check is not a verification of the hardware values inside Windows.
Profiles are saved after a successful boot check, not before it.

Checks:
  powershell -NoProfile -ExecutionPolicy Bypass -File VMHWID.ps1 -SelfTest
  powershell -NoProfile -ExecutionPolicy Bypass -File tests\HostSafety.Tests.ps1
SelfTest isolates its generated VMX, profiles, and backups and retains its
test artifacts. The regression suite uses generated fixtures and mock VM
control; its CLI checks only use read-only host queries and generated VMX.

Live host/guest apply-reboot-restore acceptance is still pending.
See ROADMAP.md and docs\checkpoints\host-safety-stage-1.md for current status.

Historical feature notes below (not all are current acceptance results):
v0.5   path G:\VM HWID   host tool verified against Workstation 17 (build 25388281)
================================================

two programs now
----------------
  VMHWID.ps1                  host. writes the vmx: uuid, serial, model, board,
                              mac, cpu, ram. verified against the binary and
                              against a real power on.
  guest\hwspoof\HWSpoof.ps1   guest. the rest of the list, the part a vmx
                              option cannot reach: disk serial/model/firmware
                              through a kernel filter, adapter names, bios cache.

  guest\hwspoof\driver\       hwdiskflt.sys source: a disk class upper filter
                              that rewrites STORAGE_DEVICE_DESCRIPTOR.
                              build needs the WDK, see hwspoof\README.txt.

what the guest program covers
-----------------------------
  green  driver  disk serial, disk model, disk firmware, sata/scsi/ide model.
                 a filter on the disk stack rewrites the descriptor, so
                 Win32_DiskDrive and ioctl readers see our strings.
  amber  rename  display, network, usb, sound, keyboard, mouse names.
  blue   bios    board and system strings in the cached HARDWARE\DESCRIPTION.
  grey   none    memory smbios, pci subsystem ids, chipset, usb hub ids.
                 compiled into the virtual chipset and the bios rom.
what v0.4 adds
--------------
  boot check with auto rollback   the tool powers the machine on headless,
                                  reads vmware.log, and if the config fails to
                                  start it puts the backup back, byte for byte.
                                  no more "applied, now the vm won't boot".
  batch a folder                  every .vmx in a folder, one pass, a table per
                                  machine: keys, changed, checks, boot.
  guest rename pass               guest\Rename-Devices.ps1 rewrites the adapter
                                  names windows shows, vmware hardware only.
  allowlist engine                from v0.3, still the gate: nothing is written
                                  that is not a real option in the binary.

why v0.3 rewrote the writers
----------------------------
v0.2 wrote option names nobody had checked. vmware-vmx.exe only honours a short
list of smbios keys, and the old tool was writing invented ones
(SMBIOS.productName, SMBIOS.memory.partNumber, scsi0:0.serialNumber, ...).
vmware ignored them silently: the grid looked full, the machine did not move.

now every key is checked against data\keys.json before it is written.
invented keys are dropped and logged, never written.

what actually moves a workstation guest
---------------------------------------
  real (white)
    uuid.bios, uuid.location + uuid.action=keep   machine uuid
    ethernetN.address, addressType=static         mac, all nics
    serialNumber (+ .reflectHost=FALSE)           system serial
    hw.model     (+ .reflectHost=FALSE)           system model
    board-id     (+ .reflectHost=FALSE)           board product
    SMBIOS.assetTag                               chassis asset tag
    SMBIOS.noOEMStrings, smbios.suppressPlatformID, use12CharSerialNumber
    cpuid.<leaf>.<reg>                            0,1,80000000,80000001,
                                                  80000008, brand 80000002..4
    memSize                                       installed ram

  partial (amber)
    ethernetN.virtualDev     e1000e / e1000
    sound.virtualDev         hdaudio / es1371
    usb.present, ehci.present, usb_xhci.present

  no knob (grey, disabled) - 30 boxes
    gpu brand/model/revision, memory brand/part/serial/asset, keyboard and
    mouse ids, pci subsystem ids, chipset, usb hub ids, disk model / serial /
    firmware / wwn, board manufacturer and version, sound sub ids, card model
    strings. they live in the virtual chipset and the bios rom, not in a vmx
    option. the tool no longer pretends otherwise.

guest side, for the ones the vmx cannot reach
---------------------------------------------
  guest\Rename-Devices.ps1
      display and network adapter names. Win32_VideoController.Name and
      Win32_NetworkAdapter.Name come from DriverDesc in the class key; the
      pci ids stay vmware, the string does not.
      only devices whose pci id is ven_15ad (vmware svga) or
      ven_15ad / ven_8086 (the intel nics vmware emulates) are touched, so
      running it on a real host is a no-op - proved with -WhatIf.
      every original string goes into a state file, -Restore puts them back.

  guest\Guest-Spoof.ps1
      machine guid, hw profile guid, product id, install date, registered
      owner, computer name. state json first, -Restore after.

  guest\Verify.ps1
      reads what the machine reports (smbios, wmi, registry), saves it, and
      with -Compare shows what moved since last run.

three landmines the probe found
-------------------------------
1. uuid survives only with uuid.action = "keep". otherwise vmware treats the
   machine as copied and rewrites uuid.bios on power on. now always pinned.
2. ethernet virtualDev = vmxnet3 needs a pcie slot reservation and a plain
   config refuses to start. pool is e1000e / e1000 only, and e1000 alone when
   the config has no pcie root ports.
3. adding present=TRUE for hardware that was not there eats the last pcie
   slot: "No PCIe slot available for Ethernet0" then vmware-vmx dies. the
   engine never adds hardware now, it only edits what exists.

proved by booting it
--------------------
  good config  -> keys 36, checks 0, boot ok (powered on 12s, stopped)
  broken disk  -> checks 1, "boot check failed, config rolled back"
                  and the vmx hash matched the pre-apply file exactly.

tree
----
  Start.bat                 launcher
  VMHWID.ps1                engine + gui
  data\options.json         44 items: id, label, col, row, support, writes
  data\keys.json            allowlist, the only keys the engine may write
  backup\                   last 30 .vmx per machine
  profiles\                 <machine>.identity.json
  guest\Guest-Spoof.ps1     identity pass
  guest\Rename-Devices.ps1  adapter naming pass
  guest\Verify.ps1          proof harness
  logs\vmhwid.log

run
---
  Start.bat
  powershell -ExecutionPolicy Bypass -File VMHWID.ps1 -SelfTest
  powershell -ExecutionPolicy Bypass -File VMHWID.ps1 -Apply -Vmx x.vmx -All
  powershell -ExecutionPolicy Bypass -File VMHWID.ps1 -Apply -Vmx x.vmx -All -TestBoot
  powershell -ExecutionPolicy Bypass -File VMHWID.ps1 -Apply -Vmx x.vmx -All -DryRun
  powershell -ExecutionPolicy Bypass -File VMHWID.ps1 -Apply -Vmx x.vmx -All -Keep
  powershell -ExecutionPolicy Bypass -File VMHWID.ps1 -Folder "G:\vms"  [-TestBoot]

gui
---
  row 1  start / stop / delete machine / open folder / del snapshots / clones
  row 2  .vmx path, pick, APPLY, restore, all, none, table
  row 3  preview, verify, save identity, use identity, log, boot test, batch,
         reuse checkbox

  boot test powers the machine on headless for ~12s and reads the log. it is
  a real power on: run it when the machine is not doing anything.

proof loop, host -> guest
-------------------------
  1. APPLY (tick what you want)
  2. boot the vm
  3. inside: powershell -ExecutionPolicy Bypass -File Verify.ps1 -Compare
     first run saves a base, every run after prints what moved:
       system.serial   System Serial Number  ->  4F2C81A9D0
       system.model    System Product Name    ->  OptiPlex 3070
       net.0.mac       00:50:56:..            ->  00:0C:29:..
  4. Rename-Devices.ps1 for adapter names, Guest-Spoof.ps1 for registry ids
  5. anything that still did not move has no knob - the table says so.

verification per apply
----------------------
  uuid shape, mac shape, addressType static, memSize /4, cpuid 8 hex,
  disk.EnableUUID present, reflectHost off, no duplicate keys, every written
  key allowed, no invented SMBIOS key in the file. selftest: 25 checks.

notes
-----
  - pciSlotNumber is never touched.
  - identity json lets you roll the same profile back after a bad roll.
  - adding an item: options.json + a case in Get-ItemWrite, and the key must
    be in keys.json or it is dropped.
