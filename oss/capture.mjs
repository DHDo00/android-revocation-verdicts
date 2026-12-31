import assert from 'node:assert/strict';
import {readFileSync,writeFileSync,mkdirSync,mkdtempSync} from 'node:fs';
import {dirname,resolve,join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {tmpdir} from 'node:os';
import {startLogcat,stopLogcat,getLogcatLogs} from './node_modules/appium-adb/build/lib/tools/logcat-commands.js';
const dir=dirname(fileURLToPath(import.meta.url));
const rep=resolve(process.argv[2]), out=resolve(process.argv[3]);
mkdirSync(out,{recursive:true});
const lock=JSON.parse(readFileSync(join(dir,'package-lock.json'),'utf8'));
const pkg=lock.packages['node_modules/appium-adb'];
assert.equal(pkg.version,'17.3.3');
assert.equal(pkg.integrity,'sha512-OfWJlmfJaAVLT7pMTS+rVDrP/52VNwkz45we+tRc8DTBBPi2Lkf9JQHp6wpjrTP4pphHLdyd9boptD99JnlCrA==');
const temp=mkdtempSync(join(tmpdir(),'oss-pages-'));
const summaries=[];
for (const device of ['phone','p11','virtual']){
  for (const session of [1,2,3]){
    const file=join(rep,'paired','evidence',device,'logcat'+session+'.txt');
    const lines=readFileSync(file,'utf8').trimEnd().split(/\r?\n/);
    assert.equal(lines.length,2689);
    assert.equal(lines[0],'--------- beginning of main');
    for (const step of [2688,500]) {
      const id=device+'-'+session+'-'+step;
      const gate=join(temp,id+'-');
      const ctx={executable:{path:process.execPath,defaultArgs:[join(dir,'recording.mjs'),file,gate,String(step)]}};
      try {
        await startLogcat.call(ctx);
        const log=ctx.logcat;
        assert.equal(log.maxBufferSize,10000);
        let total=0;
        const pages=[];
        let empty=0;
        for(let start=0;start<2688;start+=step){
          const end=Math.min(start+step,2688);
          const until=Date.now()+5000;
          while(log.logs.size<end+1){
            if(Date.now()>until)throw new Error('Timed out');
            await new Promise(r=>setTimeout(r,5));
          }
          const part=getLogcatLogs.call(ctx).map(x=>x.message);
          assert.deepEqual(part,lines.slice(total,end+1));
          total+=part.length;
          pages.push(part);
          assert.equal(getLogcatLogs.call(ctx).length,0);
          empty++;
          if(end<2688)writeFileSync(gate+String(end),'go');
        }
        assert.deepEqual(pages.flat(),lines);
        writeFileSync(join(out,id+'.json'),JSON.stringify(pages)+'\n');
        summaries.push({device,session,step,n:pages.length,lines:total,tagged:total-1,empty,capacity:log.maxBufferSize});
      } finally {await stopLogcat.call(ctx);}
    }
  }
}
console.log('Duplicate-free and in order:',summaries.length,'replays');
writeFileSync(join(out,'reads.json'),JSON.stringify(summaries,null,2)+'\n');
