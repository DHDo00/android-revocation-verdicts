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
    int session,cycle,block,width,entered,exited;
    String mode;
    ExecutorService pool;
    final CountDownLatch connected=new CountDownLatch(1);
    final ServiceConnection conn=new ServiceConnection(){
        public void onServiceConnected(ComponentName n,IBinder b){binder=b;connected.countDown();}
        public void onServiceDisconnected(ComponentName n){}
    };
    static final Uri X=Uri.parse("content://org.sec27.urilab.files/X"),Y=Uri.parse("content://org.sec27.urilab.files/Y");
    public void onCreate(Bundle b){
        super.onCreate(b);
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
        int ticket,rank,worker,tid;
        long before,after;
        String result,hash="-";
        int bytes=0;
    }
    synchronized void mark(Event e,boolean first) {
        if(first){e.ticket=++entered;e.before=SystemClock.elapsedRealtimeNanos();}
        else {e.after=SystemClock.elapsedRealtimeNanos();e.rank=++exited;}
    }
    Event read(Uri u,int worker)throws Exception{
        Event e=new Event(); e.tid=Process.myTid();e.worker=worker;
        ContentResolver resolver=ctx.getContentResolver();
        ParcelFileDescriptor fd;
        mark(e,true);
        try {fd=resolver.openFileDescriptor(u,"r");}
        catch(Exception ex){mark(e,false);e.result=ex.getClass().getName();return e;}
        mark(e,false);
        if(fd==null){e.result="null";return e;}
        try(InputStream in=new ParcelFileDescriptor.AutoCloseInputStream(fd)){
            MessageDigest d=MessageDigest.getInstance("SHA-256");
            int n;byte[] data=new byte[1024];
            while((n=in.read(data))!=-1){e.bytes+=n;d.update(data,0,n);}
            StringBuilder s=new StringBuilder();
            for(byte b:d.digest())s.append(String.format(Locale.ROOT,"%02x",b&255));
            e.hash=s.toString();e.result="read";
        }catch(Exception ex){e.result="post_open:"+ex.getClass().getName();}
        return e;
    }
    void phase(String label,Uri u,int n,boolean concurrent)throws Exception{
        List<Event> all=new ArrayList<>();
        if(concurrent){
            List<Future<Event>> jobs=new ArrayList<>();
            final CyclicBarrier barrier=new CyclicBarrier(n);
            for(int i=1;i<=n;i++){
                final int worker=i;
                jobs.add(pool.submit(new Callable<Event>(){
                    public Event call()throws Exception{
                        barrier.await(10,TimeUnit.SECONDS);
                        return read(X,worker);
                    }
                }));
            }
            for(Future<Event> job:jobs)all.add(job.get(20,TimeUnit.SECONDS));
        }else for(int i=1;i<=n;i++)all.add(read(u,i));
        for(Event e:all)requests.println(group()+","+label+","+u.getLastPathSegment()+","+e.worker+","+e.tid+","+e.ticket+","+e.rank+","+e.before+","+e.after+","+e.result+","+e.bytes+","+e.hash);
    }
    void trial()throws Exception{
        ++cycle;
        control(1,"grant");phase("A",X,1,false);
        control(2,"revoke");
        if(mode.equals("core")){
            phase("R",X,1,false);
            boolean middle=(session+cycle)%2==1;
            if(middle)phase("Y",Y,1,false);
            phase("R",X,1,false);
            if(!middle)phase("Y",Y,1,false);
        } else {
            phase("R",X,width,mode.equals("barrier"));
            phase("Y",Y,1,false);
        }
        control(1,"restore");phase("S",X,1,false);control(3,"end");
        checks.flush();requests.flush();
        if(checks.checkError()||requests.checkError())throw new IOException("recording");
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
            requests=csv("requests","phase,obj,worker,tid,ticket,rank,start_ns,end_ns,outcome,bytes,sha256");
            pool=Executors.newFixedThreadPool(8);
            Intent it=new Intent().setClassName("org.sec27.urilab.owner","org.sec27.urilab.owner.Control");
            bound=ctx.bindService(it,conn,Context.BIND_AUTO_CREATE);
            if(!bound||!connected.await(10,TimeUnit.SECONDS))throw new IllegalStateException("bind");
            mode="core";width=2;block=0;cycle=0;
            control(2,"reset");control(4,"ready");
            for(int j=0;j<6;j++)trial();
            Random rng=new Random(270000+session);
            for(int j=1;j<=20;j++){
                block=j;
                List<Integer> cases=new ArrayList<>(Arrays.asList(2,4,8,-2,-4,-8));
                Collections.shuffle(cases,rng);
                for(int c:cases){width=Math.abs(c);mode=c<0?"barrier":"serial";trial();}
            }
            control(2,"closeX");control(5,"closeY");
            b.putString("receipt","session="+session+" cycles="+cycle+" tickets="+entered+" ends="+exited);
            result=-1;
        }catch(Throwable ex){b.putString("failure",android.util.Log.getStackTraceString(ex));}
        finally{
            if(checks!=null)checks.close();if(requests!=null)requests.close();
            if(pool!=null)pool.shutdownNow();if(bound)ctx.unbindService(conn);
            finish(result,b);
        }
    }
}
