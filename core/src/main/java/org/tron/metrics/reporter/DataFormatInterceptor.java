package org.tron.metrics.reporter;

import org.tron.metrics.bean.StatDataRequest;
import org.tron.metrics.utils.GsonUtils;
import org.tron.metrics.utils.StatDataConverter;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

import okhttp3.Interceptor;
import okhttp3.Request;
import okhttp3.RequestBody;
import okhttp3.Response;
import okio.Buffer;

/**
 * Encrypts statistics with the final V2 headers supplied by the host.
 */
public class DataFormatInterceptor implements Interceptor {

    @Override
    public Response intercept(Chain chain) throws IOException {
        Request request = chain.request();

        RequestBody originalBody = request.body();
        if (originalBody == null || !"POST".equals(request.method())
                || !"/api/stat/some".equals(request.url().encodedPath())) {
            return chain.proceed(request);
        }

        // The server selects the decryption inputs from the wire. Never mix legacy and V2.
        String ts = request.header("X-TL-Timestamp");
        String signature = request.header("X-TL-Signature");
        if (!request.isHttps() || !"2".equals(request.header("X-TL-Sign-Version"))
                || ts == null || ts.isEmpty() || signature == null || signature.isEmpty()) {
            throw new IOException("stat upload aborted: missing V2 signing headers");
        }
        if (request.header("ts") != null || request.url().encodedQuery() != null) {
            throw new IOException("stat upload aborted: mixed legacy and V2 parameters");
        }

        Buffer buffer = new Buffer();
        originalBody.writeTo(buffer);
        String originalJson = buffer.readString(StandardCharsets.UTF_8);

        StatDataRequest originalStatRequest = GsonUtils.gsonToBean(originalJson, StatDataRequest.class);
        if (originalStatRequest == null) {
            throw new IOException("stat upload aborted: unparseable stat request body");
        }

        StatDataRequest encryptedStatRequest = new StatDataRequest();

        try {
            encryptedStatRequest.setX(encryptSection(originalStatRequest.getX(),
                    ReportStatConfig.VERSION_X, ts, signature));
            encryptedStatRequest.setY(encryptSection(originalStatRequest.getY(),
                    ReportStatConfig.VERSION_Y, ts, signature));
        } catch (RuntimeException e) {
            throw new IOException("stat upload aborted: encryption error", e);
        }

        if (encryptedStatRequest.getX() == null && encryptedStatRequest.getY() == null) {
            throw new IOException("stat upload aborted: empty statistics");
        }
        String encryptedJson = GsonUtils.toGsonString(encryptedStatRequest);

        RequestBody encryptedBody = RequestBody.create(
                originalBody.contentType(), encryptedJson.getBytes(StandardCharsets.UTF_8)
        );

        Request finalRequest = request.newBuilder()
                .method(request.method(), encryptedBody)
                .build();

        return chain.proceed(finalRequest);
    }

    private static String encryptSection(String data, String prefix, String ts, String signature)
            throws IOException {
        if (data == null || data.isEmpty()) return null;

        // The collector treats V1X/V1Y prefixes as plaintext. Retry with a fresh IV on collision.
        String encrypted;
        do {
            encrypted = StatDataConverter.encryptDataWithTs(data, ts, signature);
            if (encrypted == null || encrypted.isEmpty()) {
                throw new IOException("stat upload aborted: " + prefix + " encryption failed");
            }
        } while (encrypted.startsWith(prefix));
        return encrypted;
    }
}
