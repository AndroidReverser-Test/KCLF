package org.codex.vmagrowthaudit;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.os.Process;
import java.io.BufferedReader;
import java.io.File;
import java.io.FileReader;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import org.json.JSONObject;

public final class ProbeReceiver extends BroadcastReceiver {
    static { System.loadLibrary("growthaudit"); }
    private static native String sample(int mode, long address, int pages);
    private static final ExecutorService worker = Executors.newSingleThreadExecutor();
    @Override public void onReceive(Context context, Intent intent) {
        PendingResult pending = goAsync();
        int mode = intent.getIntExtra("mode", 0);
        long address = intent.getLongExtra("address", 0);
        int pages = Math.max(1, Math.min(16384, intent.getIntExtra("pages", 4096)));
        int id = intent.getIntExtra("sample", 0);
        worker.execute(() -> {
            JSONObject data = new JSONObject();
            try {
                Process.setThreadPriority(Process.THREAD_PRIORITY_BACKGROUND);
                long uiBegin = MainActivity.beginUiWindow();
                data = new JSONObject(sample(mode, address, pages));
                data.put("ui", MainActivity.endUiWindow(uiBegin));
                data.put("pid", Process.myPid());
                data.put("uid", Process.myUid());
                data.put("debuggable", (context.getApplicationInfo().flags & 2) != 0);
                try (BufferedReader status = new BufferedReader(new FileReader("/proc/self/status"))) {
                    for (String line; (line = status.readLine()) != null;) {
                        if (line.startsWith("CapEff:") || line.startsWith("Seccomp:") || line.startsWith("TracerPid:")) {
                            String[] parts = line.split(":", 2);
                            data.put(parts[0], parts[1].trim());
                        }
                    }
                }
                try (BufferedReader label = new BufferedReader(new FileReader("/proc/self/attr/current"))) {
                    data.put("domain", label.readLine().trim());
                }
            } catch (Exception | LinkageError failure) {
                try { data.put("error", failure.toString()); } catch (Exception ignored) {}
            } finally {
                try {
                    data.put("id", id);
                    File temp = new File(context.getFilesDir(), "sample_" + id + ".tmp");
                    File dest = new File(context.getFilesDir(), "sample_" + id + ".json");
                    try (FileOutputStream stream = new FileOutputStream(temp)) {
                        stream.write(data.toString().getBytes(StandardCharsets.UTF_8));
                    }
                    if (!temp.renameTo(dest)) throw new IllegalStateException("rename");
                    pending.setResultCode(1);
                } catch (Exception failure) {
                    pending.setResultData(failure.toString());
                    pending.setResultCode(2);
                }
                pending.finish();
            }
        });
    }
}
