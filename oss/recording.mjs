// Feed recorded stdout to the original appium-adb subprocess adapter. No device.
import {readFileSync,existsSync} from 'node:fs';
import assert from 'node:assert/strict';
import {setTimeout as pause} from 'node:timers/promises';
const [file,gate,step,...args]=process.argv.slice(2);
assert.deepEqual(args.slice(0,3),['logcat','-v','threadtime']);
const lines=readFileSync(file,'utf8').trimEnd().split(/\r?\n/);
const header=lines.shift();
const size=Number(step);
process.stdout.write(header+'\n');
for (let i=0; i<lines.length; i+=size) {
  const slice=lines.slice(i,i+size);
  process.stdout.write(slice.join('\n')+'\n');
  if (i+size < lines.length){
    const until=Date.now()+15000;
    while(!existsSync(gate+String(i+size))){
      if(Date.now()>until)throw new Error('Collector did not read page');
      await pause(5);
    }
  }
}
setInterval(()=>{},60000);
