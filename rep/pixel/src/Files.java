package org.sec27.urilab.owner;
import android.content.*;
import android.database.Cursor;
import android.net.Uri;
import android.os.*;
import java.io.*;
import java.util.concurrent.atomic.AtomicInteger;

public final class Files extends ContentProvider {
    static final String BASE="content://org.sec27.urilab.files/";
    static final AtomicInteger x=new AtomicInteger(), y=new AtomicInteger();
    public boolean onCreate() {
        for (String k:new String[]{"X","Y"}) {
            try (FileOutputStream f=getContext().openFileOutput(k, Context.MODE_PRIVATE)) {
                for(int i=0;i<911;i++) f.write((i*31 + k.charAt(0))&255);
            } catch (IOException e) {throw new IllegalStateException(e);}
        }
        return true;
    }
    public ParcelFileDescriptor openFile(Uri u,String mode) throws FileNotFoundException {
        String k=u.getLastPathSegment();
        if (!("X".equals(k)||"Y".equals(k)) || !u.equals(Uri.parse(BASE+k)) || !"r".equals(mode))
            throw new FileNotFoundException();
        ("X".equals(k)?x:y).incrementAndGet();
        return ParcelFileDescriptor.open(getContext().getFileStreamPath(k),ParcelFileDescriptor.MODE_READ_ONLY);
    }
    public Cursor query(Uri u,String[] a,String b,String[] c,String d){return null;}
    public String getType(Uri u){return "application/octet-stream";}
    public Uri insert(Uri u,ContentValues v){throw new UnsupportedOperationException();}
    public int delete(Uri u,String q,String[] a){throw new UnsupportedOperationException();}
    public int update(Uri u,ContentValues v,String q,String[] a){throw new UnsupportedOperationException();}
}
