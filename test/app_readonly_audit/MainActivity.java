package org.codex.vmareadonlyaudit;

import android.app.Activity;
import android.os.Bundle;
import android.widget.TextView;

public final class MainActivity extends Activity {
    static { System.loadLibrary("readonlyaudit"); }
    private static native void prepare();
    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        prepare();
        TextView view = new TextView(this);
        view.setText("Read-only mapping audit\nLocal diagnostic fixture");
        setContentView(view);
    }
}
