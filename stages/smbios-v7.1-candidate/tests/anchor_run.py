"""User-mode EPS/protocol tests only; never maps physical memory or loads SYS."""
from pathlib import Path
import json,os,subprocess,sys
stage=Path(__file__).resolve().parent.parent
build=stage/'build/anchor-tests'
build.mkdir(parents=True,exist_ok=True)
vc=Path(r'C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207')
sdk=Path(r'C:\Program Files (x86)\Windows Kits\10')
v='10.0.26100.0'
env=os.environ.copy()
env['INCLUDE']=';'.join(str(p) for p in [vc/'include',sdk/'Include'/v/'ucrt',sdk/'Include'/v/'shared',sdk/'Include'/v/'um'])
env['LIB']=';'.join(str(p) for p in [vc/'lib/x64',sdk/'Lib'/v/'ucrt/x64',sdk/'Lib'/v/'um/x64'])
env['PATH']=str(vc/'bin/Hostx64/x64')+';'+env['PATH']
results=[]
for mode,options in [('checked',['/MT','/RTC1']),('asan',['/MD','/fsanitize=address'])]:
    exe=build/f'anchor-{mode}.exe'
    cmd=[str(vc/'bin/Hostx64/x64/cl.exe'),'/nologo','/TC','/std:c11','/W4','/WX','/Od','/Zi',*options,str(stage/'tests/anchor_tests.c'),f'/Fo{build}\\',f'/Fd{build/mode}.pdb',f'/Fe{exe}','/link','kernel32.lib']
    c=subprocess.run(cmd,cwd=build,env=env,capture_output=True,text=True,errors='replace')
    (build/f'{mode}-build.txt').write_text(c.stdout+c.stderr,'utf-8',newline='\n')
    if c.returncode:print(c.stdout+c.stderr);sys.exit(1)
    r=subprocess.run([str(exe)],cwd=build,env=env,capture_output=True,text=True,errors='replace')
    print(mode,r.stdout,r.stderr)
    results.append({'mode':mode,'compile_exit':c.returncode,'run_exit':r.returncode,'stdout':r.stdout,'stderr':r.stderr})
    if r.returncode:break
(stage/'tests/anchor-results.json').write_text(json.dumps(results,indent=2),'utf-8',newline='\n')
sys.exit(0 if len(results)==2 and all(r['run_exit']==0 for r in results) else 1)
