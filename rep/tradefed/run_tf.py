from pathlib import Path
import subprocess, sys, os, hashlib, json
def run(rep,out,tree,enable_tests=True):
    root=tree/'tools/tradefederation'
    pkg=root/'prebuilts/filegroups/tradefed'
    binaries=tree/'prebuilts/jdk/jdk21/linux-x86/bin'
    core=root/'core'
    src=core/'src/com/android/tradefed/util'
    cases=core/'javatests/com/android/tradefed/util'
    jars=[pkg/f for f in ('tradefed.jar','loganalysis.jar','tradefed-tests.jar')]
    files=[src/(name+'.java') for name in ('GenericLogcatEventParser','LogcatEventParser','LogcatEventType','FixedByteArrayOutputStream')]
    tests=['LogcatEventParserTest','FixedByteArrayOutputStreamTest']
    files += [cases/(t+'.java') for t in tests]
    out.mkdir(exist_ok=True,parents=True)
    stamp={str(f.relative_to(tree)):hashlib.sha256(f.read_bytes()).hexdigest() for f in files+jars}
    (out/'inputs.json').write_text(json.dumps(stamp,indent=2)+'\n')
    classes=out/'classes'
    classes.mkdir(exist_ok=True)
    here=Path(__file__).resolve().parent
    cp=os.pathsep.join(map(str,[classes]+jars))
    subprocess.run([binaries/'javac','-proc:none','-cp',cp,'-d',classes,*files,here/'Replay.java'],check=True)
    java=[binaries/'java','-ea','-cp',cp]
    subprocess.run([*java,'Replay',rep,out],check=True)
    if enable_tests:
        subprocess.run([*java,'org.junit.runner.JUnitCore',*['com.android.tradefed.util.'+t for t in tests]],check=True)
if __name__=='__main__':
    run(*[Path(a).resolve() for a in sys.argv[1:]])
