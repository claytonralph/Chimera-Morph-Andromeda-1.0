// SPDX-License-Identifier: Apache-2.0
package dev.chimera.app;

import com.google.zxing.BarcodeFormat;
import com.google.zxing.Binarizer;
import com.google.zxing.BinaryBitmap;
import com.google.zxing.DecodeHintType;
import com.google.zxing.PlanarYUVLuminanceSource;
import com.google.zxing.ReaderException;
import com.google.zxing.common.GlobalHistogramBinarizer;
import com.google.zxing.common.HybridBinarizer;
import com.google.zxing.qrcode.QRCodeReader;
import java.util.Collections;
import java.util.EnumMap;
import java.util.Map;

/** Finds a QR code in one picture of the camera. Needs nothing of Android. */
final class Qr {
    private Qr() {}

    static String read(byte[] luminance, int w, int h) {
        Map<DecodeHintType, Object> hints = new EnumMap<>(DecodeHintType.class);
        hints.put(DecodeHintType.POSSIBLE_FORMATS, Collections.singletonList(BarcodeFormat.QR_CODE));
        hints.put(DecodeHintType.TRY_HARDER, Boolean.TRUE);
        PlanarYUVLuminanceSource s = new PlanarYUVLuminanceSource(luminance, w, h, 0, 0, w, h, false);
        // Two ways to tell dark from light; where one fails the other may not.
        for (Binarizer b : new Binarizer[] {new HybridBinarizer(s), new GlobalHistogramBinarizer(s)}) {
            try {
                return new QRCodeReader().decode(new BinaryBitmap(b), hints).getText();
            } catch (ReaderException | RuntimeException e) {
                // no code in this picture
            }
        }
        return null;
    }
}
