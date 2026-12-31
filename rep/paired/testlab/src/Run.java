package org.sec27.urilab.client;

import android.app.Instrumentation;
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
    PrintWriter requests, checks;
    int session,cycle,block,width,entered;
    String token;
    String mode;
    ExecutorService pool,eager,batch;
    final CountDownLatch connected=new CountDownLatch(1);
    final ServiceConnection conn=new ServiceConnection(){
        public void onServiceConnected(ComponentName n,IBinder b){binder=b;connected.countDown();}
        public void onServiceDisconnected(ComponentName n){}
    };
    static final Uri X=Uri.parse("content://org.sec27.urilab.files/X"),Y=Uri.parse("content://org.sec27.urilab.files/Y");
    public void onCreate(Bundle b){
        super.onCreate(b);
        token=b.getString("token");
        if(token==null||!token.matches("[a-f0-9]{16}"))throw new IllegalArgumentException();
        session=Integer.parseInt(b.getString("session"));
        if(session<1||session>3)throw new IllegalArgumentException();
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
        String outcome="?",hash="-";
        long[] t=new long[4];
        int[] tid=new int[4];
        Future<Void> ea,ba;
    }
    void record(Event e,int kind){
        int thread=Process.myTid();
        long t=SystemClock.elapsedRealtimeNanos();
        e.t[kind]=t;e.tid[kind]=thread;
        android.util.Log.i("SEC27Probe",token+"|"+cycle+"|"+"SEAB".charAt(kind)+"|"+t+"|"+
                (kind==0?"-":e.outcome)+"|"+(kind!=3?"-":(e.id==1?"1":"0")));
    }
    Event open(int id,CyclicBarrier gate)throws Exception{
        Event e=new Event();e.id=id;
        ContentResolver resolver=ctx.getContentResolver();
        record(e,0);
        try{
            ParcelFileDescriptor fd=resolver.openFileDescriptor(X,"r");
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
            public Void call(){record(e,2);return null;}
        });
        e.ba=batch.submit(new Callable<Void>(){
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
        CyclicBarrier gate=new CyclicBarrier(width);
        List<Event> all=new ArrayList<>();
        all.add(launch(1,gate).get(25,TimeUnit.SECONDS));
        control(mode.charAt(1)=='D'?2:1,"rest");
        List<Future<Event>> jobs=new ArrayList<>();
        for(int i=2;i<=width;i++)jobs.add(launch(i,gate));
        for(Future<Event> job:jobs)all.add(job.get(25,TimeUnit.SECONDS));
        for(Event e:all){
            e.ea.get(25,TimeUnit.SECONDS);e.ba.get(25,TimeUnit.SECONDS);
            StringBuilder line=new StringBuilder(group()).append(",").append(e.id);
            for(int j=0;j<4;j++)line.append(",").append(e.t[j]).append(",").append(e.tid[j]);
            requests.println(line+","+e.outcome+","+e.bytes+","+e.hash);entered++;
        }
        control(3,"end");
        checks.flush();requests.flush();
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
            requests=csv("requests","id,start_ns,start_tid,end_ns,end_tid,eager_ns,eager_tid,batch_ns,batch_tid,outcome,bytes,sha256");
            pool=Executors.newFixedThreadPool(8);
            eager=Executors.newFixedThreadPool(4);batch=Executors.newFixedThreadPool(8);
            Intent it=new Intent().setClassName("org.sec27.urilab.owner","org.sec27.urilab.owner.Control");
            bound=ctx.bindService(it,conn,Context.BIND_AUTO_CREATE);
            if(!bound||!connected.await(10,TimeUnit.SECONDS))throw new IllegalStateException("bind");
            Random rng=new Random(72600+session);
            for(int j=1;j<=12;j++){
                block=j;
                List<String> cases=new ArrayList<>();
                for(String pair:new String[]{"DD","RD","DR","RR"})
                    for(int w:new int[]{2,4,8}) cases.add(pair+w);
                Collections.shuffle(cases,rng);
                for(String c:cases){mode=c.substring(0,2);width=Integer.parseInt(c.substring(2));trial();}
            }
            control(2,"close");
            b.putString("receipt","session="+session+" cycles="+cycle+" opens="+entered);
            result=-1;
        }catch(Throwable ex){b.putString("failure",android.util.Log.getStackTraceString(ex));}
        finally{
            if(checks!=null)checks.close();if(requests!=null)requests.close();
            if(pool!=null)pool.shutdownNow();if(eager!=null)eager.shutdownNow();
            if(batch!=null)batch.shutdownNow();if(bound)ctx.unbindService(conn);
            finish(result,b);
        }
    }
}
