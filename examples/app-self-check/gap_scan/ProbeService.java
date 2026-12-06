package org.codex.vmageneric;
import android.app.Service;
import android.content.Intent;
import android.os.Binder;
import android.os.IBinder;
import android.os.Parcel;
import android.os.ParcelFileDescriptor;
import android.os.Parcelable;
import android.os.Process;
import android.os.Handler;
/* Private same-UID setup component. It supplies a binder device descriptor
 * owned by a different thread-group, then exits. No injection knowledge. */
public final class ProbeService extends Service {
    static {System.loadLibrary("gapcheck");}
    private static native int openProbe();
    private final Binder binder=new Binder() {
        @Override protected boolean onTransact(int code,Parcel data,Parcel reply,int flags) {
            if (code!=1001) return false;
            int fd=openProbe();
            if (fd<0) throw new IllegalStateException("binder device open "+fd);
            ParcelFileDescriptor parcel=ParcelFileDescriptor.adoptFd(fd);
            reply.writeInt(Process.myPid());
            parcel.writeToParcel(reply,Parcelable.PARCELABLE_WRITE_RETURN_VALUE);
            return true;
        }
    };
    @Override public IBinder onBind(Intent intent) {return binder;}
    @Override public boolean onUnbind(Intent intent) {
        new Handler(getMainLooper()).postDelayed(() -> Process.killProcess(Process.myPid()),100);
        return false;
    }
}
