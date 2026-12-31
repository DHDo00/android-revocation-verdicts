package org.sec27.duet.client;

import android.app.*;
import android.database.ContentObserver;
import android.content.*;
import android.net.Uri;
import android.os.*;
import android.os.Process;
import java.util.*;
import java.util.concurrent.*;
import java.io.*;
import java.security.MessageDigest;

public final class Run extends Instrumentation {
    Context ctx;
    IBinder binder;
    PrintWriter requests, checks, timing;
    String policy, phase;
    FileOutputStream ledger;
    long[] starts;
    HandlerThread receiver;
    ContentObserver observer;
    AppOpsManager ops;
    final List<String> notifications=Collections.synchronizedList(new ArrayList<>());
    final List<String> notes=Collections.synchronizedList(new ArrayList<>());
    static long now(){return SystemClock.elapsedRealtimeNanos();}
    void startObserving(){
        receiver=new HandlerThread("result-listener");
        receiver.start();
        observer=new ContentObserver(new Handler(receiver.getLooper())){
            @Override public void onChange(boolean self,Uri u){
                long at=now();
                if(u==null || !Marker.BASE.getAuthority().equals(u.getAuthority()))return;
                List<String> path=u.getPathSegments();
                if(path.size()==3 && path.get(0).equals("observed"))
                    notifications.add(path.get(1)+","+path.get(2)+","+at+","+Process.myTid());
            }
        };
        ctx.getContentResolver().registerContentObserver(Marker.BASE,true,observer);
        ops=ctx.getSystemService(AppOpsManager.class);
        ops.setOnOpNotedCallback(eager,new AppOpsManager.OnOpNotedCallback(){
            void log(String channel,String op){
                notes.add(channel+","+op+","+now()+","+Process.myTid());
            }
            public void onNoted(SyncNotedAppOp op){log("sync",op.getOp());}
            public void onSelfNoted(SyncNotedAppOp op){log("self",op.getOp());}
            public void onAsyncNoted(AsyncNotedAppOp op){log("async",op.getOp());}
        });
    }
    void export(String stem,String header,List<String> lines)throws Exception{
        try(PrintWriter w=new PrintWriter(ctx.openFileOutput(stem+session+".csv",0))){
            w.println(header);
            synchronized(lines){for(String x:lines)w.println(x);}
            if(w.checkError())throw new IOException(stem);
        }
    }
    void finishObserving()throws Exception{
        long deadline=now()+16000000000L;
        while(notifications.size()<entered && now()<deadline)Thread.sleep(50);
        Thread.sleep(500);
        ctx.getContentResolver().unregisterContentObserver(observer);
        ops.setOnOpNotedCallback(null,null);
        receiver.quitSafely();receiver.join(3000);
        export("observers","cycle,outcome,arrival_ns,tid",notifications);
        export("appops","channel,op,arrival_ns,tid",notes);
    }
    int session,cycle,block,width,entered;
    String token;
    String mode;
    ExecutorService pool,eager,batch;
    final CountDownLatch connected=new CountDownLatch(1);
    final ServiceConnection conn=new ServiceConnection(){
        public void onServiceConnected(ComponentName n,IBinder b){binder=b;connected.countDown();}
        public void onServiceDisconnected(ComponentName n){}
    };
    static final Uri X=Uri.parse("content://org.sec27.duet.files/X"),Y=Uri.parse("content://org.sec27.duet.files/Y");
    public void onCreate(Bundle b){
        super.onCreate(b);
        token=b.getString("token");
        if(token==null||!token.matches("[a-f0-9]{16}"))throw new IllegalArgumentException();
        session=Integer.parseInt(b.getString("session"));
        phase=b.getString("phase");
        if(!(phase.equals("overlap")||phase.equals("cost")))throw new IllegalArgumentException();
        if(session<0||session>3)throw new IllegalArgumentException();
        start();
    }
    String group(){return session+","+block+","+cycle+","+mode+","+width;}
    int check(Uri uri){return ctx.checkUriPermission(uri,Process.myPid(),Process.myUid(),1);}
    void control(int op,String phase)throws Exception{
        Parcel q=Parcel.obtain(), a=Parcel.obtain();
        try{
            if(!binder.transact(op,q,a,0))throw new IllegalStateException("command");
            a.readException();
            checks.println(group()+","+phase+","+op+","+a.readInt()+","+a.readInt()+","+a.readInt()+","+a.readInt()+","+check(X)+","+check(Y)+","+Process.myPid()+","+Process.myUid());
        }finally{q.recycle();a.recycle();}
    }
    static final class Event {
        int id,bytes;
        long callStart,callEnd;
        String outcome="?",hash="-";
        long[] t=new long[4];
        int[] tid=new int[4];
        Future<Void> ea,ba;
    }
    void record(Event e,int kind){
        int thread=Process.myTid();
        long t=SystemClock.elapsedRealtimeNanos();
        e.t[kind]=t;e.tid[kind]=thread;
        if(policy.equals("overlap"))return;
        if(kind==0 && starts!=null)starts[e.id-1]=t;
        if(!policy.equals("full") && !(kind==3 && (policy.equals("flag")||policy.equals("plain"))))return;
        String body=token+"|"+cycle+"|"+"SEAB".charAt(kind)+"|"+t+"|"+(kind==0?"-":e.outcome);
        if(kind==3 && !policy.equals("plain"))body+=e.id==1?"|1":"|0";
        android.util.Log.i("SEC27Duet",body);
    }
    Event open(int id,CyclicBarrier gate)throws Exception{
        Event e=new Event();e.id=id;
        ContentResolver resolver=ctx.getContentResolver();
        record(e,0);
        try{
            ParcelFileDescriptor fd;
            e.callStart=now();
            try{fd=resolver.openFileDescriptor(X,"r");}finally{e.callEnd=now();}
            if(fd==null)throw new IOException("null fd");
            try(InputStream is=new ParcelFileDescriptor.AutoCloseInputStream(fd)){
                int n;byte[] buf=new byte[1024];
                MessageDigest d=MessageDigest.getInstance("SHA-256");
                while((n=is.read(buf))!=-1){e.bytes+=n;d.update(buf,0,n);}
                StringBuilder s=new StringBuilder();
                for(byte b:d.digest())s.append(String.format(Locale.ROOT,"%02x",b&255));
                e.hash=s.toString();e.outcome="R";
            }
        }catch(SecurityException denied){e.outcome="D";}
        record(e,1);
        e.ea=eager.submit(new Callable<Void>(){
            public Void call(){
                record(e,2);
                if(gate==null)Marker.publish(resolver,cycle,e.outcome);
                return null;
            }
        });
        if(gate!=null)e.ba=batch.submit(new Callable<Void>(){
            public Void call()throws Exception{gate.await(20,TimeUnit.SECONDS);record(e,3);return null;}
        });
        return e;
    }
    Future<Event> launch(final int k,final CyclicBarrier gate){
        return pool.submit(new Callable<Event>(){public Event call()throws Exception{return open(k,gate);}});
    }
    void trial()throws Exception{
        cycle++;
        control(1,"reset");
        control(mode.charAt(0)=='D'?2:1,"first");
        boolean two=policy.equals("overlap");
        CyclicBarrier gate=two?null:new CyclicBarrier(width);
        List<Event> all=new ArrayList<>();
        long begin=now();
        starts=(policy.equals("ram")||policy.equals("sync"))?new long[width]:null;
        Future<Event> first=launch(1,gate);
        Future<Event> second=two?launch(2,gate):null;
        all.add(first.get(25,TimeUnit.SECONDS));
        if(two)all.add(second.get(25,TimeUnit.SECONDS));
        long transition=now();
        control(mode.charAt(1)=='D'?2:1,"rest");
        long switched=now();
        List<Future<Event>> jobs=new ArrayList<>();
        for(int i=two?3:2;i<=width;i++)jobs.add(launch(i,gate));
        for(Future<Event> job:jobs)all.add(job.get(25,TimeUnit.SECONDS));
        for(Event e:all){
            e.ea.get(25,TimeUnit.SECONDS);
            if(e.ba!=null)e.ba.get(25,TimeUnit.SECONDS);
        }
        long commit=now();
        if(policy.equals("sync")){
            java.nio.ByteBuffer buf=java.nio.ByteBuffer.allocate(8+width*8);
            buf.putInt(cycle);buf.putInt(width);
            for(long t:starts)buf.putLong(t);
            ledger.write(buf.array());
            ledger.getFD().sync();
        }
        long finish=now();
        timing.println(group()+","+policy+","+begin+","+finish+","+transition+","+switched+","+commit);
        for(Event e:all){
            StringBuilder line=new StringBuilder(group()).append(",").append(e.id);
            for(int j=0;j<4;j++)line.append(",").append(e.t[j]).append(",").append(e.tid[j]);
            requests.println(line+","+e.outcome+","+e.bytes+","+e.hash+","+e.callStart+","+e.callEnd+","+(starts==null?0:starts[e.id-1]));entered++;
        }
        control(3,"end");
        checks.flush();requests.flush();timing.flush();
        if(timing.checkError())throw new IOException("timing");
        if(checks.checkError()||requests.checkError())throw new IOException("write failed");
    }
    PrintWriter csv(String name,String header)throws Exception {
        PrintWriter w=new PrintWriter(ctx.openFileOutput(name+session+".csv",Context.MODE_PRIVATE));
        w.println("session,block,cycle,mode,width,"+header);return w;
    }
    public void onStart(){
        ctx=getTargetContext();Bundle b=new Bundle();int result=0;
        boolean bound=false;
        try {
            checks=csv("checks","phase,code,owner_pid,owner_uid,x_count,y_count,x_permission,y_permission,client_pid,client_uid");
            requests=csv("requests","id,start_ns,start_tid,end_ns,end_tid,eager_ns,eager_tid,batch_ns,batch_tid,outcome,bytes,sha256,call_start,call_end,retained");
            timing=csv("timing","policy,begin_ns,finish_ns,transition_ns,switched_ns,commit_ns");
            pool=Executors.newFixedThreadPool(8);
            eager=Executors.newFixedThreadPool(4);batch=Executors.newFixedThreadPool(8);
            Intent it=new Intent().setClassName("org.sec27.duet.owner","org.sec27.duet.owner.Control");
            bound=ctx.bindService(it,conn,Context.BIND_AUTO_CREATE);
            if(!bound||!connected.await(10,TimeUnit.SECONDS))throw new IllegalStateException("bind");
            boolean two=phase.equals("overlap");
            if(two)startObserving();else ledger=ctx.openFileOutput("ledger"+session+".bin",0);
            Random rng=new Random((two?91200:92800)+session);
            for(int j=two?1:0;j<=(session==0?(two?1:0):(two?36:12));j++){
                block=j;
                List<String> cases=new ArrayList<>();
                for(String pair:(two?new String[]{"RD","DR"}:new String[]{"DD","RD","DR","RR"}))
                    for(int w:(two?new int[]{4,8}:new int[]{2,4,8})) cases.add(pair+w);
                Collections.shuffle(cases,rng);
                for(String c:cases){
                    mode=c.substring(0,2);width=Integer.parseInt(c.substring(2));
                    if(two){policy="overlap";trial();continue;}
                    List<String> arms=Arrays.asList("off","plain","flag","ram","sync","full");
                    Collections.shuffle(arms,rng);
                    for(String arm:arms){policy=arm;trial();}
                }
            }
            if(two)finishObserving();else ledger.close();
            control(2,"close");
            b.putString("receipt","session="+session+" cycles="+cycle+" opens="+entered+" notifications="+notifications.size()+" notes="+notes.size());
            result=-1;
        }catch(Throwable ex){b.putString("failure",android.util.Log.getStackTraceString(ex));}
        finally{
            if(receiver!=null)receiver.quitSafely();if(timing!=null)timing.close();
            if(checks!=null)checks.close();if(requests!=null)requests.close();
            if(pool!=null)pool.shutdownNow();if(eager!=null)eager.shutdownNow();
            if(batch!=null)batch.shutdownNow();if(bound)ctx.unbindService(conn);
            finish(result,b);
        }
    }
}
