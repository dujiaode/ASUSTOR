# [CVE-TBD] ASUSTOR AS6404T ADM 4.0.7.RVG1 NULL Pointer Dereference in upload_cert.cgi (CWE-476)

## VulDB Submission Fields

- Vendor: ASUSTOR
- Product: AS6404T
- Version or Commit: ADM 4.0.7.RVG1
- Vulnerability: NULL Pointer Dereference (CWE-476)
- Advisory / Exploit URL: replace this with the URL of this directory after copying it to your public repository
- Description:

```
A NULL pointer dereference was discovered in ASUSTOR ADM 4.0.7.RVG1 (x64 firmware image X64_G3_4.0.7.RVG1.img, affecting all x64 models including AS6404T). The certificate upload handler /usr/builtin/webman/portal/apis/information/upload_cert.cgi reads the "act" request parameter into a pointer that it explicitly sets to NULL on two paths (parameter absent, or session validation failure) and then passes that pointer to strcmp("import-cert", act) unconditionally, crashing the CGI process with SIGSEGV. Because one of the NULL-setting paths is the failed authentication path, an unauthenticated remote attacker who can reach the ADM web interface (TCP/8000 or TCP/8001 by default) can crash the handler with a single GET request that omits the act parameter. Reproduction: GET /portal/apis/information/upload_cert.cgi returns HTTP 500 (process killed by SIGSEGV); the same request with a valid session and act=import-cert returns the normal JSON response, and any request carrying an act parameter survives. The crash kills the CGI worker for that request; repeated requests crash handler processes continuously, providing an unauthenticated denial of service against the certificate management function with signal-11 process deaths and log flooding. The CGI process runs as root. Proposed CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L (5.3).
```

---

## Technical Disclosure

### Summary

The ADM certificate upload CGI dereferences a NULL string pointer whenever the `act`
request parameter is absent. The parameter pointer is set to NULL on the
"parameter missing" path and on the "session validation failed" path, but the subsequent
action dispatch calls `strcmp("import-cert", act)` regardless. Any unauthenticated request
without `act` therefore crashes the process.

### Affected Product

- Vendor: ASUSTOR
- Product: AS6404T and all x64 ADM models supported by the G3 image (as31xx/32xx/50xx/51xx/
  52xx/53xx/61xx/62xx/63xx/64xx/65xx/66xx/67xx/70xx/71xx series)
- Firmware: ADM **4.0.7.RVG1** (build 2024-07-16), image `X64_G3_4.0.7.RVG1.img`,
  SHA-256 `13bba13419d77e2002ffba275156d8d01d928f0589f98ab77fd797fe58edce3c`
- Component: `/usr/builtin/webman/portal/apis/information/upload_cert.cgi`
  (x86-64 ELF, stripped)
- Web front end: lighttpd 1.4.58, TCP/8000 HTTP and TCP/8001 HTTPS by default
- Affected versions: 4.0.7.RVG1 is verified. Later ADM builds were not tested.

### Vulnerability Details and Root Cause

- Type: NULL pointer dereference (**CWE-476**), reachable unauthenticated (**CWE-306**
  exposure)
- Entry point: `GET/POST /portal/apis/information/upload_cert.cgi` without an `act`
  parameter (with or without a session)
- Vulnerable code: `upload_cert.cgi` `main()` at `0x401120` (reproduced from the
  decompiled binary):

```c
v3 = O_CGI_AGENT::Revive_Session(agent);
if ( v3 )                                  /* session missing/invalid */
{
    puts("{ \"success\": false, \"error_code\": 5000 }");   /* or 5053 */
    goto LABEL_4;
}
Param = (const char *)O_CGI_AGENT::Get_Param(agent, "act");
if ( !Param )                              /* act parameter absent */
{
    puts("{ \"success\": false, \"error_code\": 5301 }");
LABEL_4:
    Param = 0;                             /* pointer forced to NULL */
}
if ( strcmp("import-cert", Param) )        /* NULL dereference - SIGSEGV */
{
    ...
}
```

Both the failed-authentication path and the missing-parameter path converge on
`Param = 0`, and the next statement dereferences `Param` inside `strcmp`.

### Authentication Requirements and Attack Conditions

- No authentication is required: an unauthenticated request (no `sid`) takes the
  `Revive_Session() != 0` branch, which sets the pointer to NULL before the crash.
- The crash also occurs for authenticated sessions when `act` is absent, but the
  security-relevant path is the unauthenticated one.
- Network access to the ADM HTTP/HTTPS port is sufficient; a single GET request crashes
  the handler process.

### Proof of Concept and Reproduction

The complete raw requests are in `poc-request.txt`. Verified against the original
firmware binaries rehosted with the firmware's own lighttpd 1.4.58:

```
GET /portal/apis/information/upload_cert.cgi HTTP/1.1
Host: nas:8000

→ HTTP/1.1 500 Internal Server Error      (CGI killed by SIGSEGV)
```

Control requests confirm the crash condition:

| Request                                        | Result              |
|------------------------------------------------|---------------------|
| no parameters                                  | HTTP 500 (SIGSEGV)  |
| sid=<valid admin session> (no act)             | HTTP 500 (SIGSEGV)  |
| sid=<valid admin session>&act=import-cert      | normal JSON response|
| sid=<invalid>&act=x                            | HTTP 500 (SIGSEGV)  |

The server-side process death was confirmed by strace/qemu tracing of the handler
(`+++ killed by SIGSEGV +++`) and by the lighttpd 500 response generated when the CGI
process dies without output.

### Observed Results and Evidence

- Unauthenticated single-request crash (HTTP 500) reproduced consistently on every
  request lacking `act`.
- Normal operation resumes immediately for requests that include `act`, confirming the
  crash is per-request (CGI process model) and specific to the missing-parameter path.

### Security Impact

- Unauthenticated remote denial of service against the ADM certificate management
  endpoint: each malformed request kills a CGI worker process (signal 11), causing
  continuous process churn, core dump/log noise and resource consumption.
- The CGI executes as root; while this specific defect is a NULL dereference without a
  demonstrated control-flow impact, unauthenticated memory-safety crashes in a root
  process warrant defense-in-depth attention.

### CWE and CVSS Vector

- CWE-476: NULL Pointer Dereference
- CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L (5.3)

### Related CVEs / Novelty Analysis

- ASUSTOR advisory index AS-2021-001 through AS-2026-025 reviewed; AS-2026-001 covers
  certificate *validation* issues (CVE-2026-24932/24933/24934+), not the upload handler's
  parameter handling.
- CVE-2026-24936 (AS-2026-002) is an unauthenticated arbitrary file write in the Active
  Directory service component - a different component and impact.
- Exploit-DB #45200 (2018, aggrecate_js.cgi) concerns a different endpoint and flaw.
- No public report describing a crash in `upload_cert.cgi` was found.

### Suggested Remediation

- Return immediately after emitting the error on both the missing-parameter and
  failed-session paths; never fall through to `strcmp` with a NULL pointer.
- Prefer `if (!Param) { respond(...); return 0; }` over shared labels that clear the
  pointer and continue.
- Add a NULL argument guard before every string comparison of request parameters.

### Disclosure Status

- Vendor notification: not yet sent for this report.
- CVE: not assigned (CVE-TBD).
- Public disclosure: this document is the initial technical disclosure.
