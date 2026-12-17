/* Minimal recovery page for loopback verification (stage 1).
 * Replaced by the full ZTE UI once the U-Boot net hook is proven. */
#ifndef F7615_WEB_HTML_H
#define F7615_WEB_HTML_H

static const char WEB_INDEX_HTML[] =
"<!DOCTYPE html><html lang='zh-CN'><head><meta charset='utf-8'>"
"<meta name='viewport' content='width=device-width,initial-scale=1'>"
"<title>F7615MV30 Web Recovery</title>"
"<style>body{font-family:sans-serif;background:#0f172a;color:#e2e8f0;padding:24px}"
"h1{color:#38bdf8}.card{background:#1e293b;padding:20px;border-radius:12px;max-width:640px}"
"button,input{font-size:16px;padding:8px 14px;margin:8px 0}</style></head><body>"
"<div class='card'><h1>F7615MV30 Web Recovery</h1>"
"<p>U-Boot network hook active. Browser reached the recovery console.</p>"
"<form method='POST' action='/upload' enctype='multipart/form-data'>"
"<input type='file' name='fw'><br><button type='submit'>Upload firmware</button></form>"
"<form method='POST' action='/reboot'><button type='submit'>Reboot</button></form>"
"</div></body></html>";

#endif
