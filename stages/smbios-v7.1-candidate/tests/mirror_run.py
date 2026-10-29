"""Build/run only the user-mode injected-operation registry mirror core tests."""
from pathlib import Path
import json
import os
import subprocess
import sys

stage = Path(__file__).resolve().parent.parent
build = stage / 'build' / 'mirror-tests'
build.mkdir(parents=True, exist_ok=True)
vc = Path(r'C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207')
sdk = Path(r'C:\Program Files (x86)\Windows Kits\10')
version = '10.0.26100.0'
env = os.environ.copy()
env['INCLUDE'] = ';'.join(str(p) for p in [vc/'include', sdk/'Include'/version/'ucrt', sdk/'Include'/version/'shared', sdk/'Include'/version/'um'])
env['LIB'] = ';'.join(str(p) for p in [vc/'lib/x64', sdk/'Lib'/version/'ucrt/x64', sdk/'Lib'/version/'um/x64'])
env['PATH'] = str(vc/'bin/Hostx64/x64')+';'+env['PATH']
results = []
for name, options in [('checked', ['/MT', '/RTC1']), ('asan', ['/MD', '/fsanitize=address'])]:
    exe = build/f'mirror-{name}.exe'
    cmd = [str(vc/'bin/Hostx64/x64/cl.exe'), '/nologo', '/TC', '/std:c11', '/W4', '/WX', '/Od', '/Zi', *options,
           str(stage/'tests/mirror_tests.c'), str(stage/'core/hws_mirror.c'),
           f'/Fo{build}\\', f'/Fd{build/name}.pdb', f'/Fe{exe}', '/link', 'kernel32.lib']
    compiled = subprocess.run(cmd, cwd=build, env=env, capture_output=True, text=True, errors='replace')
    (build/f'{name}-build.txt').write_text(compiled.stdout+compiled.stderr, 'utf-8')
    print(name, 'compile:', compiled.returncode)
    if compiled.returncode:
        print(compiled.stdout+compiled.stderr)
        sys.exit(1)
    ran = subprocess.run([str(exe)], cwd=build, env=env, capture_output=True, text=True, errors='replace')
    (build/f'{name}-run.txt').write_text(ran.stdout+ran.stderr, 'utf-8')
    print(ran.stdout+ran.stderr)
    results.append({'mode': name, 'compile_exit': compiled.returncode, 'run_exit': ran.returncode, 'stdout': ran.stdout, 'stderr': ran.stderr})
    if ran.returncode:
        break
(stage/'tests/mirror-results.json').write_text(json.dumps(results, indent=2), 'utf-8', newline='\n')
sys.exit(0 if len(results)==2 and all(r['run_exit']==0 for r in results) else 1)
