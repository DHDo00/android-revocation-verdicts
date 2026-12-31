"""Explicit lab run only: python3 -B study.py P8_TRANSPORT P11_TRANSPORT BUILD"""
from collect import run,root,sha
from verify import validate
import sys,json
if __name__=='__main__':
    if not __debug__:raise RuntimeError('assertions required')
    _,p8,p11,build=sys.argv
    for site in ('p8','p11'):
        validate('pilot',site)
        pilot=json.loads((root/'pilot'/site/'manifest.json').read_text())
        assert all(sha(root/build/(k+'.apk'))==v for k,v in pilot['apk'].items())
        assert not (root/'study'/site).exists()
    for transport,site in [(p8,'p8'),(p11,'p11')]:
        run(transport,site,'study',root/build,root/'study'/site)
        validate('study',site)
