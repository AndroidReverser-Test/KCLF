package org.codex.vmafullscan;

import android.app.Activity;
import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.os.Bundle;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.Process;
import android.view.Choreographer;
import android.view.FrameMetrics;
import android.view.View;
import android.view.Window;
import android.view.WindowManager;
import org.json.JSONArray;
import org.json.JSONObject;
import java.util.Arrays;

public final class MainActivity extends Activity {
    static { System.loadLibrary("fullscan"); }
    private static final int CAPACITY = 8192;
    private static final long[] uiTimes = new long[CAPACITY];
    private static final long[] frameTimes = new long[CAPACITY];
    private static final long[] totalTimes = new long[CAPACITY];
    private static final long[] deadlines = new long[CAPACITY];
    private static final int[] droppedReports = new int[CAPACITY];
    private static long ticks, frameCount;
    private static volatile long allocationBytes, allocationRounds;
    private static volatile String workloadError = "";
    private volatile boolean alive = true;
    private HandlerThread metricsThread;
    private Scene scene;
    private static native void prepare();
    private static native int loadWorkload(boolean churn);
    private static native int highPressure();
    private static native int growthControl();
    private static native int finiteStackLab();

    static long beginUiWindow() { return System.nanoTime(); }

    private static JSONObject distribution(long[] values, int count) throws Exception {
        JSONObject result = new JSONObject();
        result.put("count", count);
        if (count > 0) {
            long[] sorted = Arrays.copyOf(values, count);
            Arrays.sort(sorted);
            result.put("p50_ns", sorted[(int)Math.ceil(count * .50) - 1]);
            result.put("p95_ns", sorted[(int)Math.ceil(count * .95) - 1]);
            result.put("p99_ns", sorted[(int)Math.ceil(count * .99) - 1]);
            result.put("max_ns", sorted[count - 1]);
        }
        return result;
    }

    static synchronized JSONObject endUiWindow(long start) throws Exception {
        long end = System.nanoTime(), maxGap = 0, prior = 0;
        int tickCount = 0, metricsCount = 0, missed = 0, dropped = 0;
        long[] totals = new long[CAPACITY], overruns = new long[CAPACITY];
        JSONArray rawTotal = new JSONArray(), rawDeadline = new JSONArray();
        for (long i = Math.max(0, ticks - CAPACITY); i < ticks; i++) {
            long stamp = uiTimes[(int)(i % CAPACITY)];
            if (stamp < start || stamp > end) continue;
            if (prior > 0) maxGap = Math.max(maxGap, stamp - prior);
            prior = stamp;
            tickCount++;
        }
        for (long i = Math.max(0, frameCount - CAPACITY); i < frameCount; i++) {
            int index = (int)(i % CAPACITY);
            if (frameTimes[index] < start || frameTimes[index] > end) continue;
            long total = totalTimes[index], deadline = deadlines[index];
            if (total < 0 || deadline <= 0) continue;
            totals[metricsCount] = total;
            overruns[metricsCount] = total - deadline;
            if (total > deadline) missed++;
            dropped += droppedReports[index];
            rawTotal.put(total);
            rawDeadline.put(deadline);
            metricsCount++;
        }
        JSONObject data = new JSONObject();
        data.put("ticks", tickCount);
        data.put("max_tick_gap_ns", maxGap);
        data.put("window_ns", end - start);
        data.put("frame_total", distribution(totals, metricsCount));
        data.put("frame_overrun", distribution(overruns, metricsCount));
        data.put("over_deadline_frames", missed);
        data.put("dropped_metric_reports", dropped);
        data.put("frame_total_ns", rawTotal);
        data.put("frame_deadline_ns", rawDeadline);
        data.put("allocated_bytes_total", allocationBytes);
        data.put("allocation_rounds_total", allocationRounds);
        data.put("workload_error", workloadError);
        return data;
    }

    private static synchronized void recordTick(long stamp) {
        uiTimes[(int)(ticks % CAPACITY)] = stamp;
        ticks++;
    }
    private static synchronized void recordFrame(FrameMetrics m, int dropped) {
        if (m.getMetric(FrameMetrics.FIRST_DRAW_FRAME) == 1) return;
        int index = (int)(frameCount % CAPACITY);
        frameTimes[index] = m.getMetric(FrameMetrics.INTENDED_VSYNC_TIMESTAMP);
        totalTimes[index] = m.getMetric(FrameMetrics.TOTAL_DURATION);
        deadlines[index] = m.getMetric(FrameMetrics.DEADLINE);
        droppedReports[index] = dropped;
        frameCount++;
    }

    private final Choreographer.FrameCallback animation = new Choreographer.FrameCallback() {
        @Override public void doFrame(long stamp) {
            if (!alive) return;
            recordTick(stamp);
            scene.offset = (float)((stamp / 1000000L) % 12000) / 12000f;
            scene.invalidate();
            Choreographer.getInstance().postFrameCallback(this);
        }
    };
    private void runAllocations() {
        Process.setThreadPriority(Process.THREAD_PRIORITY_BACKGROUND);
        byte[][] retained = new byte[128][];
        int slot = 0;
        try {
            while (alive) {
                for (int i = 0; i < 16; i++) {
                    byte[] data = new byte[16 * 1024];
                    for (int at = 0; at < data.length; at += 4096) data[at] = (byte)slot;
                    retained[slot++ % retained.length] = data;
                    allocationBytes += data.length;
                }
                JSONObject model = new JSONObject("{\"title\":\"Local catalogue\",\"items\":[1,2,3,4,5]}");
                if (model.getJSONArray("items").length() != 5) throw new IllegalStateException("model");
                allocationRounds++;
                Thread.sleep(80);
            }
        } catch (Exception ex) { workloadError = ex.toString(); }
    }

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        getFilesDir();
        // Explicit laboratory profile only; never part of scanner startup.
        if (getIntent().getBooleanExtra("finite_stack_lab", false)) {
            int stackResult = finiteStackLab();
            if (stackResult != 0) throw new IllegalStateException("lab stack limit " + stackResult);
        }
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        prepare();
        int result = loadWorkload(getIntent().getBooleanExtra("churn", true));
        if (result != 0) throw new IllegalStateException("native workload " + result);
        if (getIntent().getBooleanExtra("growth_control", false)) {
            int growthResult = growthControl();
            if (growthResult != 0) throw new IllegalStateException("growth workload " + growthResult);
        }
        if (getIntent().getBooleanExtra("high_churn", false)) {
            int highResult = highPressure();
            if (highResult != 0) throw new IllegalStateException("high mapping workload " + highResult);
        }
        metricsThread = new HandlerThread("frame-metrics", Process.THREAD_PRIORITY_BACKGROUND);
        metricsThread.start();
        getWindow().addOnFrameMetricsAvailableListener(
            (Window window, FrameMetrics metrics, int dropped) -> recordFrame(metrics, dropped),
            new Handler(metricsThread.getLooper()));
        scene = new Scene(this);
        setContentView(scene);
        Choreographer.getInstance().postFrameCallback(animation);
        new Thread(this::runAllocations, "model-worker").start();
    }
    @Override public void onDestroy() {
        alive = false;
        Choreographer.getInstance().removeFrameCallback(animation);
        metricsThread.quitSafely();
        super.onDestroy();
    }

    private static final class Scene extends View {
        final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
        final String[] titles = {"Saved places", "Recent activity", "Downloads", "Offline collection",
            "Account settings", "Local library", "Reading list", "Help centre"};
        float offset;
        Scene(Context context) { super(context); }
        @Override protected void onDraw(Canvas canvas) {
            canvas.drawColor(Color.rgb(244, 246, 248));
            float density = getResources().getDisplayMetrics().density, row = 110 * density;
            for (int i = -1; i < 24; i++) {
                float y = i * row - offset * row;
                paint.setColor(Color.WHITE);
                canvas.drawRoundRect(16 * density, y + 8 * density, getWidth() - 16 * density,
                    y + row - 8 * density, 12 * density, 12 * density, paint);
                paint.setColor(Color.rgb(45, 80, 110));
                canvas.drawCircle(49 * density, y + row / 2, 18 * density, paint);
                paint.setColor(Color.rgb(24, 35, 44));
                paint.setTextSize(17 * density);
                canvas.drawText(titles[(i + 24) % titles.length], 82 * density, y + 45 * density, paint);
                paint.setColor(Color.rgb(105, 118, 130));
                paint.setTextSize(13 * density);
                canvas.drawText("Available on this device", 82 * density, y + 70 * density, paint);
            }
        }
    }
}


