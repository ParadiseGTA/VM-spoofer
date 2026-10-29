HWSpoof - guest side program
============================

two pieces:
  HWSpoof.ps1          the window. lives next to this file.
  driver\hwdiskflt.sys kernel filter for the disk class, built from driver\.

what each item means on this side
---------------------------------
  green   driver   disk serial / model / firmware. a filter driver sits on the
                   disk stack and rewrites STORAGE_DEVICE_DESCRIPTOR, so
                   Win32_DiskDrive and every check tool reading
                   IOCTL_STORAGE_QUERY_PROPERTY get our strings.

  amber   rename   display, network, usb, sound, keyboard, mouse names.
                   DriverDesc / DeviceDesc in the class and enum keys.
                   Win32_VideoController.Name and Win32_NetworkAdapter.Name
                   read from there. pci ids stay vmware.

  blue    bios     board and system strings, written into the cached
                   HKLM\HARDWARE\DESCRIPTION\System\BIOS. some tools read it,
                   wmi still reads firmware for the rest - partial by design.

  grey    none     no method at runtime. memory smbios, pci subsystem ids,
                   chipset, usb hub ids. they are compiled into the virtual
                   chipset and the bios rom. greyed, with a reason on hover.

build the driver
----------------
  done, and it works:
    kit   10.0.28000.0   (km headers + km libs)
    vc    2022 BuildTools 14.44, cl + link
    out   driver\bin\x64\Release\hwdiskflt.sys   8192 bytes, PE32+ native
    signed with a self signed code signing cert, 9608 bytes after the signature

  repeat it:
    1. cd driver
    2. build.bat                 finds the kit and vcvars itself, then cl + link
    3. powershell -File sign.ps1   signs, then turns test signing on if elevated
    4. reboot
    5. HWSpoof.ps1 -> Driver install -> reboot -> Driver start

  why cl and link by hand: the WDK registers its kernel platform toolset only
  through the full VS integration. msbuild refused the project on this box
  ("SDK 10.0.28000.0 not found") even though the km headers were sitting
  right there. build.bat calls cl with /kernel and the km include path, then
  links /DRIVER /SUBSYSTEM:NATIVE against ntoskrnl.lib hal.lib
  BufferOverflowK.lib. two files, no msbuild, no toolset.

  unsigned drivers do not load. test signing is the lab answer, a release
  needs an attestation or ev certificate.

  note on paths: the kit lives under "Program Files (x86)", so build.bat has
  no parenthesised blocks - a bare (x86) inside one ends the block early.
  that cost a build.
driver parameters
-----------------
  HKLM\SYSTEM\CurrentControlSet\Services\hwdiskflt\Parameters
    Serial    REG_SZ
    Model     REG_SZ
    Firmware  REG_SZ
    Vendor    REG_SZ

  APPLY writes them, then sends IOCTL_HWD_RELOAD to \\.\HwDiskFilter so the
  driver re-reads without stopping. no reboot, no service restart, no risk of
  stopping a filter that the boot disk is sitting on. if the reload fails and
  the service is up, it falls back to stop/start; if the driver is not loaded
  the values are just stored for the next boot.

  IOCTL_HWD_RELOAD = CTL_CODE(0x8000, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS)
                   = 0x80002000

raw scan
--------
  Scan reads two ways:
    wmi      Win32_DiskDrive / Win32_ComputerSystem / Win32_BaseBoard
    raw      IOCTL_STORAGE_QUERY_PROPERTY(StorageDeviceProperty) straight at
             \\.\PhysicalDrive0..2, parsed field by field out of
             STORAGE_DEVICE_DESCRIPTOR
  raw needs elevation. it is the honest check: if raw still shows the old
  string, the filter is not in the stack, whatever wmi says.

order of work in the vm
-----------------------
  1. host tool: APPLY the vmx side (uuid, serial, model, board, mac, cpu)
  2. boot
  3. HWSpoof.ps1 -> tick, APPLY
     - driver items write Parameters and restart the service
     - bios items write the cached strings
     - rename items rewrite adapter descriptions
  4. Scan   shows what windows reports right now
  5. reboot if you touched names or the driver

  Rename-Devices.ps1 sits one level up (guest\Rename-Devices.ps1); keep the
  folder layout or copy it next to HWSpoof.ps1.

state
-----
  every APPLY writes C:\ProgramData\VMHWID\hwspoof-state.json before touching
  anything: bios strings and driver parameters as they were.
  Restore puts them back and calls the rename pass with -Restore.

honest limits
-------------
  - the driver rewrites what the storage stack reports. a tool that reads the
    raw vmdk, or a kernel driver of its own that talks to the miniport
    directly, bypasses it.
  - bios cache is a cache. after a real reboot windows rebuilds it from
    firmware, so the vmx values are what actually stick; the cache path is for
    tools that read that key without re-asking firmware.
  - rename path changes what device manager and wmi show for names, not the
    hardware ids.
  - nothing here fights patchguard, because nothing here hooks the kernel
    image. the filter is a normal device stack citizen.
