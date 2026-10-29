# starts the hwspoof kernel drivers after boot has settled.
# the scheduled task runs this 25 s after ONSTART.
$ErrorActionPreference = 'SilentlyContinue'
& sc.exe start hwdiskflt | Out-Null
& sc.exe start hwsmbios | Out-Null
