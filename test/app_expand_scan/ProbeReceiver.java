package org.codex.vmaexpandlive;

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
    static { System.loadLibrary("expandcheck"); }
    private static native String sample(int rounds, int pauseMs, boolean enabled, int maxQueries);
    private static final ExecutorService worker = Executors.newSingleThreadExecutor();
    @Override public void onReceive(Context context, Intent intent) {
        PendingResult pending = goAsync();
        int count = Math.max(1, Math.min(20, intent.getIntExtra("count", 12)));
        int pause = Math.max(0, Math.min(2000, intent.getIntExtra("pause_ms", 400)));
        int id = intent.getIntExtra("sample", 0);
        boolean enabled = intent.getBooleanExtra("enabled", true);
        int maxQueries = Math.max(16, Math.min(16384, intent.getIntExtra("max_queries", 4096)));
        worker.execute(() -> {
            JSONObject data = new JSONObject();
            try {
                Process.setThreadPriority(Process.THREAD_PRIORITY_BACKGROUND);
                long uiStart = MainActivity.beginUiWindow();
                data = new JSONObject(sample(count, pause, enabled, maxQueries));
                data.put("ui_window", MainActivity.endUiWindow(uiStart));
                data.put("pid", Process.myPid());
                data.put("uid", Process.myUid());
                data.put("debuggable", (context.getApplicationInfo().flags & 2) != 0);
                try (BufferedReader status = new BufferedReader(new FileReader("/proc/self/status"))) {
                    for (String line; (line = status.readLine()) != null;) {
                        if (line.startsWith("CapEff:") || line.startsWith("TracerPid:")) {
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
                    File staging = new File(context.getFilesDir(), "sample_" + id + ".tmp");
                    File complete = new File(context.getFilesDir(), "sample_" + id + ".json");
                    try (FileOutputStream stream = new FileOutputStream(staging)) {
                        stream.write(data.toString().getBytes(StandardCharsets.UTF_8));
                    }
                    if (!staging.renameTo(complete)) throw new IllegalStateException("result rename");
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

