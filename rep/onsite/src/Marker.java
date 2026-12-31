package org.sec27.duet.client;
import android.content.*;
import android.database.Cursor;
import android.net.Uri;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

// An app-owned result count changes once per observed outcome. No call key in the URI.
public final class Marker extends ContentProvider {
    static final Uri BASE=Uri.parse("content://org.sec27.duet.results/observed");
    static final ConcurrentHashMap<Uri,AtomicInteger> counts=new ConcurrentHashMap<>();
    static void publish(ContentResolver cr,int group,String result){
        Uri key=Uri.withAppendedPath(Uri.withAppendedPath(BASE,Integer.toString(group)),result);
        counts.computeIfAbsent(key,k->new AtomicInteger()).incrementAndGet();
        cr.notifyChange(key,null,0);
    }
    public boolean onCreate(){return true;}
    public Cursor query(Uri u,String[] a,String b,String[] c,String d){return null;}
    public String getType(Uri u){return null;}
    public Uri insert(Uri u,ContentValues v){throw new UnsupportedOperationException();}
    public int delete(Uri u,String q,String[] a){throw new UnsupportedOperationException();}
    public int update(Uri u,ContentValues v,String q,String[] a){throw new UnsupportedOperationException();}
}
