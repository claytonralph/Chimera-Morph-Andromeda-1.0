// SPDX-License-Identifier: Apache-2.0
package dev.chimera.app;

import android.app.Application;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;

public final class App extends Application {
    @Override
    public void onCreate() {
        super.onCreate();
        if (!inGuard()) Core.begin(this);
    }

    /** GuardService has a process of its own and needs nothing of the program. */
    private static boolean inGuard() {
        try {
            byte[] name = Files.readAllBytes(Paths.get("/proc/self/cmdline"));
            return new String(name, StandardCharsets.UTF_8).trim().endsWith(":guard");
        } catch (IOException e) {
            return false;
        }
    }
}
