package br.cofre.hibrido;

import android.app.Activity;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.util.Base64;
import android.view.WindowManager;
import android.webkit.JavascriptInterface;
import android.webkit.ValueCallback;
import android.webkit.PermissionRequest;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.FrameLayout;
import android.widget.Toast;

import java.io.OutputStream;

public class MainActivity extends Activity {
    private static final int PICK = 1, SAVE = 2;
    private ValueCallback<Uri[]> picker;
    private byte[] pending;

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        // Impede capturas de tela e a prévia na lista de apps recentes.
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);

        WebView web = new WebView(this);
        WebSettings s = web.getSettings();
        s.setJavaScriptEnabled(true);
        s.setAllowFileAccess(false);
        s.setAllowContentAccess(false);
        s.setSaveFormData(false);
        s.setDomStorageEnabled(true); // só contatos (chaves públicas) ficam salvos
        s.setDatabaseEnabled(false);
        s.setCacheMode(WebSettings.LOAD_NO_CACHE);
        s.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        WebView.setWebContentsDebuggingEnabled(false);
        web.setImportantForAutofill(WebView.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS);
        web.addJavascriptInterface(new Saver(), "AndroidSave");
        web.addJavascriptInterface(new Sharer(), "AndroidShare");
        web.setWebViewClient(new WebViewClient() {
            @Override
            public boolean shouldOverrideUrlLoading(WebView v, WebResourceRequest r) {
                return true; // nenhuma navegação para fora da página local
            }
        });
        web.setWebChromeClient(new WebChromeClient() {
            @Override
            public void onPermissionRequest(PermissionRequest request) {
                // Só a câmera, só para ler QR codes dentro do app.
                for (String r : request.getResources()) {
                    if (PermissionRequest.RESOURCE_VIDEO_CAPTURE.equals(r)) {
                        if (checkSelfPermission(android.Manifest.permission.CAMERA)
                                == android.content.pm.PackageManager.PERMISSION_GRANTED) {
                            request.grant(new String[]{r});
                        } else {
                            requestPermissions(new String[]{android.Manifest.permission.CAMERA}, 3);
                            request.deny();
                        }
                        return;
                    }
                }
                request.deny();
            }
            @Override
            public boolean onShowFileChooser(WebView v, ValueCallback<Uri[]> cb, FileChooserParams p) {
                if (picker != null) picker.onReceiveValue(null);
                picker = cb;
                Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT)
                        .addCategory(Intent.CATEGORY_OPENABLE).setType("*/*");
                startActivityForResult(i, PICK);
                return true;
            }
        });

        // Mantém o conteúdo fora das barras do sistema (Android 15+).
        FrameLayout root = new FrameLayout(this);
        root.setFitsSystemWindows(true);
        root.addView(web);
        setContentView(root);
        web.loadUrl("file:///android_asset/index.html");
        handleViewIntent(getIntent(), web);
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
    }

    private void handleViewIntent(Intent intent, WebView web) {
        if (intent == null || !Intent.ACTION_VIEW.equals(intent.getAction())) return;
        Uri uri = intent.getData();
        if (uri == null) return;
        new Thread(() -> {
            try (java.io.InputStream in = getContentResolver().openInputStream(uri)) {
                if (in == null) return;
                java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
                byte[] buf = new byte[65536]; int n;
                while ((n = in.read(buf)) > 0) {
                    out.write(buf, 0, n);
                    if (out.size() > 52 * 1024 * 1024) return;
                }
                String name = uri.getLastPathSegment();
                if (name == null) name = "arquivo.cofre";
                name = name.replaceAll("[^\\p{L}\\p{N}._ -]", "_");
                String b64 = Base64.encodeToString(out.toByteArray(), Base64.NO_WRAP);
                String js = "window.aurumOpenFile && window.aurumOpenFile('" + name + "','" + b64 + "')";
                runOnUiThread(() -> web.postDelayed(() -> web.evaluateJavascript(js, null), 1500));
            } catch (Exception ignored) { }
        }).start();
    }

    private class Sharer {
        @JavascriptInterface
        public void share(String name, String data) {
            try {
                String safe = (name == null ? "arquivo.cofre" : name.replaceAll("[^\\p{L}\\p{N}._ -]", "_"));
                byte[] bytes = Base64.decode(data, Base64.DEFAULT);
                java.io.File dir = new java.io.File(getCacheDir(), "shared");
                dir.mkdirs();
                java.io.File f = new java.io.File(dir, safe);
                try (java.io.FileOutputStream out = new java.io.FileOutputStream(f)) { out.write(bytes); }
                Uri uri = Uri.parse("content://br.cofre.hibrido.files/" + Uri.encode(safe));
                Intent i = new Intent(Intent.ACTION_SEND).setType("application/octet-stream")
                        .putExtra(Intent.EXTRA_STREAM, uri)
                        .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
                runOnUiThread(() -> startActivity(Intent.createChooser(i, "Enviar arquivo lacrado")));
            } catch (Exception e) {
                runOnUiThread(() -> Toast.makeText(MainActivity.this, "Não consegui compartilhar", Toast.LENGTH_LONG).show());
            }
        }
    }

    private class Saver {
        @JavascriptInterface
        public void save(String name, String data) {
            // A ponte valida por conta própria: nome seguro e tamanho limitado.
            final String safe = (name == null ? "arquivo"
                    : name.replaceAll("[^\\p{L}\\p{N}._ -]", "_").replaceAll("^\\.+", ""));
            final String title = safe.isEmpty() ? "arquivo"
                    : safe.substring(0, Math.min(safe.length(), 120));
            if (data == null || data.length() > 72 * 1024 * 1024) {
                runOnUiThread(() -> Toast.makeText(MainActivity.this,
                        "Arquivo grande demais para salvar", Toast.LENGTH_LONG).show());
                return;
            }
            final byte[] bytes;
            try {
                bytes = Base64.decode(data, Base64.DEFAULT);
            } catch (IllegalArgumentException e) {
                runOnUiThread(() -> Toast.makeText(MainActivity.this,
                        "Dados inválidos, nada foi salvo", Toast.LENGTH_LONG).show());
                return;
            }
            runOnUiThread(() -> {
                if (pending != null) {
                    Toast.makeText(MainActivity.this,
                            "Termine de salvar o arquivo anterior primeiro", Toast.LENGTH_LONG).show();
                    return;
                }
                pending = bytes;
                Intent i = new Intent(Intent.ACTION_CREATE_DOCUMENT)
                        .addCategory(Intent.CATEGORY_OPENABLE)
                        .setType("application/octet-stream")
                        .putExtra(Intent.EXTRA_TITLE, title);
                startActivityForResult(i, SAVE);
            });
        }
    }

    @Override
    protected void onDestroy() {
        if (pending != null) java.util.Arrays.fill(pending, (byte) 0);
        pending = null;
        super.onDestroy();
    }

    @Override
    protected void onActivityResult(int code, int result, Intent data) {
        Uri uri = result == RESULT_OK && data != null ? data.getData() : null;
        if (code == PICK && picker != null) {
            picker.onReceiveValue(uri == null ? null : new Uri[]{uri});
            picker = null;
        } else if (code == SAVE) {
            String msg = "Arquivo NÃO salvo";
            if (uri != null && pending != null) {
                try (OutputStream out = getContentResolver().openOutputStream(uri)) {
                    out.write(pending);
                    msg = "Arquivo salvo";
                } catch (Exception e) {
                    msg = "Falha ao salvar o arquivo";
                }
            }
            if (pending != null) java.util.Arrays.fill(pending, (byte) 0);
            pending = null;
            Toast.makeText(this, msg, Toast.LENGTH_LONG).show();
        }
    }
}
