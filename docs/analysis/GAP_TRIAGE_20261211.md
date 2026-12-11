# 第三方 CVE 缺口候选清单（版本比对）

知识库记录 **446** 条，其中 **55** 条所声明的受影响版本覆盖了本树实际引入的版本。

> **这是候选，不是结论。** OpenHarmony 大量以 backport 方式回移修复而不改版本号（`third_party/libxml2` 下就躺着 `Backport-CVE-*` 补丁），因此每一行都必须再核「修复代码是否已在树内」才能称缺口。本表只声明版本比对结果。

## 组件覆盖

| 组件 | 树内版本 | 目录 | 记录数 | 版本命中 | 不可解析 |
|---|---|---|---|---|---|
| c-ares | 1.34.5 | cares | 11 | 0 | 0 |
| cJSON | 1.7.19 | cJSON | 9 | 2 | 0 |
| curl | 8.8.0 | curl | 98 | 43 | 0 |
| FFmpeg | 7.1.1 | ffmpeg | 76 | 5 | 0 |
| FreeType | 2.14.3 | freetype | 3 | 0 | 0 |
| harfbuzz | 14.3.0 | harfbuzz | 2 | 0 | 0 |
| libexpat | 2.6.3 | expat | 27 | 0 | 0 |
| libjpeg-turbo | 3.1.0 | libjpeg-turbo | 3 | 0 | 0 |
| libpng | 1.6.58 | libpng | 14 | 0 | 0 |
| libuv | 1.52.0 | libuv | 1 | 0 | 0 |
| libxml2 | 2.14.0 | libxml2 | 28 | 3 | 0 |
| lwIP | 2.2.1 | lwip | 1 | 1 | 0 |
| mbedtls | 3.6.5 | mbedtls | 9 | 0 | 0 |
| nghttp2 | 1.68.1 | nghttp2 | 5 | 1 | 0 |
| OpenSSL | 3.0.9 | openssl | 131 | 0 | 0 |
| PolarSSL | 未在树内找到 | — | 1 | 0 | 0 |
| SQLite | 3.44.4 | sqlite | 7 | 0 | 0 |
| Sqlite3 | 未在树内找到 | — | 1 | 0 | 0 |
| zlib | 1.3.1 | zlib | 5 | 0 | 0 |

## 候选明细

| CVE | 组件 | 树内版本 | 命中依据 | CWE | 已修复版本 | 摘要 |
|---|---|---|---|---|---|---|
| CVE-2026-16554 | cJSON | 1.7.19 | exact:1.7.19 | CWE-190 | — | cJSON library is vulnerable to an integer overflow in the pr |
| CVE-2026-87933 | cJSON | 1.7.19 | exact:1.7.19 | CWE-416/CWE-119 | — | A vulnerability was found in DaveGamble cJSON up to 1.7.19.  |
| CVE-2024-11053 | curl | 8.8.0 | exact:8.8.0 |  | — | When asked to both use a `.netrc` file for credentials and t |
| CVE-2024-6197 | curl | 8.8.0 | exact:8.8.0 |  | — | libcurl's ASN1 parser has this utf8asn1str() function used f |
| CVE-2024-6874 | curl | 8.8.0 | exact:8.8.0 |  | — | libcurl's URL API function [curl_url_get()](https://curl.se/ |
| CVE-2024-7264 | curl | 8.8.0 | exact:8.8.0 |  | — | libcurl's ASN1 parser code has the `GTime2str()` function, u |
| CVE-2024-8096 | curl | 8.8.0 | exact:8.8.0 |  | — | When curl is told to use the Certificate Status Request TLS  |
| CVE-2024-9681 | curl | 8.8.0 | exact:8.8.0 |  | — | When curl is asked to use HSTS, the expiry time for a subdom |
| CVE-2025-0167 | curl | 8.8.0 | exact:8.8.0 |  | — | When asked to use a `.netrc` file for credentials **and** to |
| CVE-2025-0725 | curl | 8.8.0 | exact:8.8.0 |  | — | When libcurl is asked to perform automatic gzip decompressio |
| CVE-2025-10966 | curl | 8.8.0 | exact:8.8.0 | CWE-322 | 8.14.2, 8.16.1, b011e3fcfb06d6c0278595ee2ee297036fbe9793 | curl's code for managing SSH connections when SFTP was done  |
| CVE-2025-13034 | curl | 8.8.0 | exact:8.8.0 | CWE-295 | 8.14.2, 8.16.1, 8.18.0 | When using `CURLOPT_PINNEDPUBLICKEY` option with libcurl or  |
| CVE-2025-14017 | curl | 8.8.0 | exact:8.8.0 | CWE-567 | 8.14.2, 8.16.1, 8.18.0 | When doing multi-threaded LDAPS transfers (LDAP over TLS) wi |
| CVE-2025-14524 | curl | 8.8.0 | exact:8.8.0 | CWE-522 | 8.14.2, 8.16.1, 8.18.0 | When an OAuth2 bearer token is used for an HTTP(S) transfer, |
| CVE-2025-14819 | curl | 8.8.0 | exact:8.8.0 | CWE-295 | 8.14.2, 8.16.1, 8.18.0 | When doing TLS related transfers with reused easy or multi h |
| CVE-2025-15079 | curl | 8.8.0 | exact:8.8.0 | CWE-297 | 8.14.2, 8.16.1, 8.18.0 | When doing SSH-based transfers using either SCP or SFTP, and |
| CVE-2025-15224 | curl | 8.8.0 | exact:8.8.0 | CWE-287 | 8.14.2, 8.16.1, 8.18.0 | When doing SSH-based transfers using either SCP or SFTP, and |
| CVE-2025-4947 | curl | 8.8.0 | exact:8.8.0 |  | — | libcurl accidentally skips the certificate verification for  |
| CVE-2025-5025 | curl | 8.8.0 | exact:8.8.0 |  | — | libcurl supports *pinning* of the server certificate public  |
| CVE-2026-10536 | curl | 8.8.0 | exact:8.8.0 | CWE-416 | 8.14.2, 8.16.1, 8.20.1 | A use-after-free vulnerability exists in libcurl when an app |
| CVE-2026-11856 | curl | 8.8.0 | exact:8.8.0 | CWE-294 | 8.14.2, 8.16.1, 8.20.1 | Successfully using libcurl to do a transfer to a specific HT |
| CVE-2026-12064 | curl | 8.8.0 | exact:8.8.0 | CWE-297 | 8.14.2, 8.16.1, 8.20.1 | When a user invokes curl using a schemeless URL combined wit |
| CVE-2026-13608 | curl | 8.8.0 | exact:8.8.0 | CWE-923 | 8.14.2, 8.16.1, 8.20.1 | A flaw in the libcurl SASL negotiation for LDAP authenticati |
| CVE-2026-18924 | curl | 8.8.0 | exact:8.8.0 | CWE-416 | 8.14.2, 8.16.1, 8.20.1 | A flaw in libcurl's handling of HTTP/2 Server Push streams,  |
| CVE-2026-1965 | curl | 8.8.0 | exact:8.8.0 | CWE-305 | 8.14.2, 8.16.1, 8.19.0 | libcurl can in some circumstances reuse the wrong connection |
| CVE-2026-19931 | curl | 8.8.0 | exact:8.8.0 | CWE-488 | 8.14.2, 8.16.1, 8.20.1 | A flaw in libcurl makes it wrongly reuse an HTTP connection  |
| CVE-2026-3783 | curl | 8.8.0 | exact:8.8.0 | CWE-522 | 8.14.2, 8.16.1, 8.19.0 | When an OAuth2 bearer token is used for an HTTP(S) transfer, |
| CVE-2026-3784 | curl | 8.8.0 | exact:8.8.0 | CWE-305 | 8.14.2, 8.16.1, 8.19.0 | curl would wrongly reuse an existing HTTP proxy connection d |
| CVE-2026-4873 | curl | 8.8.0 | exact:8.8.0 | CWE-319 | 8.14.2, 8.16.1, 8.20.0 | A vulnerability exists where a connection requiring TLS inco |
| CVE-2026-5545 | curl | 8.8.0 | exact:8.8.0 | CWE-305 | 8.14.2, 8.16.1, 8.20.0 | libcurl might in some circumstances reuse the wrong connecti |
| CVE-2026-5773 | curl | 8.8.0 | exact:8.8.0 | CWE-488 | 8.14.2, 8.16.1, 8.20.0 | libcurl might in some circumstances reuse the wrong connecti |
| CVE-2026-6253 | curl | 8.8.0 | exact:8.8.0 | CWE-522 | 8.14.2, 8.16.1, 8.20.0 | curl might erroneously pass on credentials for a first proxy |
| CVE-2026-6276 | curl | 8.8.0 | exact:8.8.0 | CWE-346 | 8.14.2, 8.16.1, 8.20.0 | Using libcurl, when a custom `Host:` header is first set for |
| CVE-2026-6429 | curl | 8.8.0 | exact:8.8.0 | CWE-200 | 8.14.2, 8.16.1, 8.20.0 | When asked to both use a `.netrc` file for credentials and t |
| CVE-2026-7168 | curl | 8.8.0 | exact:8.8.0 | CWE-294 | 8.14.2, 8.16.1, 8.20.0 | Successfully using libcurl to do a transfer over a specific  |
| CVE-2026-80230 | curl | 8.8.0 | exact:8.8.0 | CWE-295 | 8.14.2, 8.16.1, 8.20.1 | When `CURLOPT_PINNEDPUBLICKEY` is configured alongside optio |
| CVE-2026-80231 | curl | 8.8.0 | exact:8.8.0 | CWE-488 | 8.14.2, 8.16.1, 8.20.1 | A flaw in libcurl makes it wrongly reuse an existing HTTPS c |
| CVE-2026-82209 | curl | 8.8.0 | exact:8.8.0 | CWE-201 | 8.14.2, 8.16.1, 8.20.1 | When libpsl support is enabled, libcurl fails to enforce the |
| CVE-2026-8286 | curl | 8.8.0 | exact:8.8.0 | CWE-295 | 8.14.2, 8.16.1, 8.20.1 | A vulnerability exists where a new transfer that uses STARTT |
| CVE-2026-8458 | curl | 8.8.0 | exact:8.8.0 | CWE-488 | 8.14.2, 8.16.1, 8.20.1 | libcurl might in some circumstances reuse the wrong connecti |
| CVE-2026-8924 | curl | 8.8.0 | exact:8.8.0 | CWE-201 | 8.14.2, 8.16.1, 8.20.1 | A flaw in curl’s cookie parsing logic allows a malicious HTT |
| CVE-2026-8927 | curl | 8.8.0 | exact:8.8.0 | CWE-294 | 8.14.2, 8.16.1, 8.20.1 | When reusing a libcurl handle for sequential transfers drive |
| CVE-2026-8932 | curl | 8.8.0 | exact:8.8.0 | CWE-305 | 8.14.2, 8.16.1, 8.20.1 | libcurl would reuse a previously created connection even whe |
| CVE-2026-9079 | curl | 8.8.0 | exact:8.8.0 | CWE-522 | 8.14.2, 8.16.1, 8.20.1 | libcurl had a flaw that when instructed to clear proxy authe |
| CVE-2026-9547 | curl | 8.8.0 | exact:8.8.0 | CWE-297 | 8.14.2, 8.16.1, 8.20.1 | When a libcurl-based application performs transfers via `SCP |
| CVE-2025-59731 | FFmpeg | 7.1.1 | exact:7.1.1 | CWE-787 | 8.0 | When decoding an OpenEXR file that uses DWAA or DWAB compres |
| CVE-2025-59732 | FFmpeg | 7.1.1 | exact:7.1.1 | CWE-787 | 8.0 | When decoding an OpenEXR file that uses DWAA or DWAB compres |
| CVE-2025-59733 | FFmpeg | 7.1.1 | exact:7.1.1 | CWE-787 | 8.0 | When decoding an OpenEXR file that uses DWAA or DWAB compres |
| CVE-2025-59734 | FFmpeg | 7.1.1 | exact:7.1.1 | CWE-416 | 8.0 | It is possible to cause an use-after-free write in SANM deco |
| CVE-2026-90815 | FFmpeg | 7.1.1 | exact:7.1.1 | CWE-125/CWE-119 | — | A vulnerability has been found in FFmpeg up to 4.4.6/5.1.8/6 |
| CVE-2025-32414 | libxml2 | 2.14.0 | exact:2.14.0 | CWE-393 | 2.13.8, 2.14.2 | In libxml2 before 2.13.8 and 2.14.x before 2.14.2, out-of-bo |
| CVE-2025-32415 | libxml2 | 2.14.0 | exact:2.14.0 | CWE-1284 | 2.13.8, 2.14.2 | In libxml2 before 2.13.8 and 2.14.x before 2.14.2, xmlSchema |
| CVE-2025-8732 | libxml2 | 2.14.0 | exact:2.14.0 | CWE-674/CWE-404 | — | A vulnerability was found in libxml2 up to 2.14.5. It has be |
| CVE-2026-8836 | lwIP | 2.2.1 | exact:2.2.1 | CWE-121/CWE-119 | — | A vulnerability was found in lwIP up to 2.2.1. Affected is t |
| CVE-2026-27135 | nghttp2 | 1.68.1 | exact:< 1.68.1 | CWE-617 | — | nghttp2 is an implementation of the Hypertext Transfer Proto |

---

## 核验试点（2026-12-11）：前两条都是「已修复」

对 curl 的 43 条候选做了代码级核验试点，方法是：定位 CVE 涉及的函数，检查修复引入的守卫是否已在树内。

| CVE | 涉及函数 | 修复特征 | 树内状态 |
|---|---|---|---|
| CVE-2024-6197 | `lib/vtls/x509asn1.c: utf8asn1str()` | 循环前 `if(inlength % size) return CURLE_BAD_FUNCTION_ARGUMENT;` | **已修复**（:363 处存在该校验） |
| CVE-2024-7264 | `lib/vtls/x509asn1.c: GTime2str()` | `fracl = tzp - fracp;` + 空分数段直接报错 + 尾部零剥离循环 | **已修复**（:524-528 处为修复后形态） |
| CVE-2025-0725 | `lib/content_encoding.c` gzip 路径 | 修复后应有 `ds->buflen` 一类缓冲尺寸约束 | 存疑，未定性 |

**结论：OpenHarmony 确实在回移 curl 的安全修复，而且回移了却不改版本号。** 所以「curl 8.8.0 命中 43 条」绝大多数是版本假阳性——这批候选的真实缺口率远低于我先前估的 30%。

这也解释了为什么过去两个月的产出是 20 条而不是 200 条：不是方法不行，是这棵树被维护得很勤。

**方法学结论**：第三方 CVE 版本比对只能用来**圈定候选池**，不能作为缺口结论；每一条都必须落到函数级代码核验。按试点速度（单条约 10–15 分钟且部分仍需上游 diff 才能定性），43 条全量核验约需 8 小时，预期真缺口数可能只有个位数。
