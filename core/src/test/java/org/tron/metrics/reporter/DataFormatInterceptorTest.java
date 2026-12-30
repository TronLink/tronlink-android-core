package org.tron.metrics.reporter;

import org.junit.Test;

import java.io.IOException;

import okhttp3.MediaType;
import okhttp3.OkHttpClient;
import okhttp3.Protocol;
import okhttp3.Request;
import okhttp3.RequestBody;
import okhttp3.Response;
import okhttp3.ResponseBody;
import retrofit2.Retrofit;
import retrofit2.adapter.rxjava2.RxJava2CallAdapterFactory;
import retrofit2.converter.gson.GsonConverterFactory;

import static org.junit.Assert.assertSame;
import static org.junit.Assert.fail;

public class DataFormatInterceptorTest {
    private static final String URL = "https://reports.example/api/stat/some";
    private final OkHttpClient client = new OkHttpClient.Builder()
            .addInterceptor(new DataFormatInterceptor())
            .addInterceptor(chain -> new Response.Builder().request(chain.request())
                    .protocol(Protocol.HTTP_1_1).code(200).message("OK")
                    .body(ResponseBody.create(null, "")).build())
            .build();

    private static Request.Builder post(String url) {
        return new Request.Builder().url(url).header("X-TL-Sign-Version", "2")
                .header("X-TL-Timestamp", "1800000000000").header("X-TL-Signature", "fixture")
                .post(RequestBody.create(MediaType.get("application/json"), "{}"));
    }

    @Test
    public void prefixedBaseUrl_stillRequiresV2BeforeSendingStatistics() {
        ReporterHttpApi api = new Retrofit.Builder()
                .baseUrl("https://reports.example/prefix/")
                .client(client)
                .addConverterFactory(GsonConverterFactory.create())
                .addCallAdapterFactory(RxJava2CallAdapterFactory.create())
                .build().create(ReporterHttpApi.class);

        // No signing interceptor: an upload must stop at the V2 check, even with a base path.
        api.uploadStatData(RequestBody.create(MediaType.get("application/json"), "{\"X\":\"V1X|test\"}"))
                .test().assertNoValues().assertError(error -> error instanceof IOException
                        && error.getMessage().contains("missing V2 signing headers"));
    }

    @Test
    public void missingOrMixedInputsStopBeforeReadingTheBody() throws Exception {
        for (Request request : new Request[]{
                post(URL).removeHeader("X-TL-Timestamp").build(),
                post(URL).removeHeader("X-TL-Signature").build(),
                post(URL).header("ts", "1800000000000").build(),
                post(URL + "?signature=legacy").build()}) {
            try (Response ignored = client.newCall(request).execute()) {
                fail("Unexpected statistics upload");
            } catch (IOException expected) {
                org.junit.Assert.assertTrue(expected.getMessage().contains("V2"));
            }
        }
    }

    @Test
    public void otherPathsAndMethodsPassThroughUnchanged() throws Exception {
        for (Request request : new Request[]{
                post(URL + "/other").build(), post(URL).get().build(),
                post("https://reports.example/api/stat/action2?next=/api/stat/some").build()}) {
            try (Response response = client.newCall(request).execute()) {
                assertSame(request, response.request());
            }
        }
    }
}
