package org.sec27.urilab.owner;
import android.app.Service;
import android.content.Intent;
import android.net.Uri;
import android.os.*;
public final class Control extends Service {
    private static final String CLIENT="org.sec27.urilab.client";
    private final Binder b=new Binder(){
        @Override protected boolean onTransact(int code, Parcel request,Parcel reply,int flags) throws RemoteException {
            if(code<1||code>5)return super.onTransact(code, request,reply,flags);
            enforceCallingPermission("org.sec27.urilab.CONTROL","test pair only");
            long t=Binder.clearCallingIdentity();
            try{
                Uri u=Uri.parse(Files.BASE+(code>3?"Y":"X"));
                if(code==1||code==4)grantUriPermission(CLIENT,u,Intent.FLAG_GRANT_READ_URI_PERMISSION);
                if(code==2||code==5)revokeUriPermission(CLIENT,u,Intent.FLAG_GRANT_READ_URI_PERMISSION);
                reply.writeNoException();
                reply.writeInt(android.os.Process.myPid()); reply.writeInt(android.os.Process.myUid());
                reply.writeInt(Files.x.get()); reply.writeInt(Files.y.get());
                return true;
            }finally{Binder.restoreCallingIdentity(t);}
        }
    };
    public IBinder onBind(Intent i){return b;}
}
