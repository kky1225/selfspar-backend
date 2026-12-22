"""보안 헤더 점검. 도메인·API 대상 주소에 브라우저처럼 몇 번 접속해서 응답의 보안 헤더, 쿠키 옵션, HTTPS 설정을 확인한다.
규칙과 심각도는 ZAP의 수동 점검 규칙(https://www.zaproxy.org/docs/alerts/)과 OWASP 치트시트를 따른다.
공격 요청은 보내지 않고 GET만 보낸다. 응답 본문은 읽지 않는다."""
import json
import logging
import re
import ssl

import httpx

from findings.models import Finding
from projects.models import Target

from .base import Cancelled, FindingData, ModuleResult, ScanError, ScanModule

# httpx는 요청마다 전체 주소를 INFO 로그로 남긴다. 주소의 쿼리에 든 일회용 값이 worker 로그에 남지 않게 끈다.
logging.getLogger('httpx').setLevel(logging.WARNING)

# 규칙을 바꾸면 올린다. 같은 서버라도 규칙이 다르면 결과가 달라지므로 도구 버전 칸에 함께 남긴다.
RULES_VERSION = '1'
USER_AGENT = f'selfspar/{RULES_VERSION} (security headers check)'
# 요청 하나를 기다리는 시간(초)
REQUEST_TIMEOUT = 10
# 같은 호스트 안에서 따라가는 주소 이동(리다이렉트) 수
MAX_REDIRECTS = 5
REDIRECT_STATUSES = {301, 302, 303, 307, 308}
# 저장 칸 길이(Finding.location, fingerprint, title)와 근거·쿠키 이름을 남기는 최대 글자 수
FIELD_LIMIT = 500
TITLE_LIMIT = 300
EVIDENCE_LIMIT = 300
COOKIE_NAME_LIMIT = 100
# 이름에 이 단어가 든 응답 헤더는 값을 가린다. 로그인 토큰 같은 값이 원본 결과 파일에 남지 않게 한다.
SECRET_HEADER_WORDS = ('cookie', 'token', 'secret', 'auth', 'key', 'session', 'password', 'jwt', 'csrf')
# 값에 주소가 들어가는 응답 헤더. 주소에 토큰이 섞일 수 있고 규칙에서 쓰지 않으므로 값을 가린다. Location은 주소만 정리해서 남긴다.
URL_HEADERS = {'content-location', 'refresh', 'link'}
HTML_TYPES = {'text/html', 'application/xhtml+xml'}
# worker 컨테이너 안에서 이 주소는 내 컴퓨터가 아니라 컨테이너 자신이다.
LOCAL_HOSTS = {'localhost', '127.0.0.1', '::1'}

ZAP_ALERT = 'https://www.zaproxy.org/docs/alerts/{}/'
OBSERVATORY = 'https://developer.mozilla.org/en-US/observatory/docs/tests_and_scoring'
REST_CHEAT_SHEET = 'https://cheatsheetseries.owasp.org/cheatsheets/REST_Security_Cheat_Sheet.html'
TLS_CHEAT_SHEET = 'https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html'

# 규칙 이름 → (제목, 심각도, 참고 문서). 심각도는 ZAP 규칙의 위험도를 따르고, ZAP에 없는 HTTPS 규칙은 Mozilla Observatory를 따른다.
RULES = {
    'https-not-used': ('HTTPS를 쓰지 않음', Finding.Severity.HIGH, OBSERVATORY),
    'http-not-redirected': ('http로 접속하면 https로 넘어가지 않음', Finding.Severity.MEDIUM, OBSERVATORY),
    'certificate-invalid': ('HTTPS 인증서를 신뢰할 수 없음', Finding.Severity.HIGH, TLS_CHEAT_SHEET),
    'csp-missing': ('CSP 헤더 없음', Finding.Severity.MEDIUM, ZAP_ALERT.format(10038)),
    'clickjacking-missing': ('클릭재킹 방지 헤더 없음', Finding.Severity.MEDIUM, ZAP_ALERT.format(10020)),
    'nosniff-missing': ('X-Content-Type-Options 헤더 없음', Finding.Severity.LOW, ZAP_ALERT.format(10021)),
    'hsts-missing': ('HSTS 헤더 없음', Finding.Severity.LOW, ZAP_ALERT.format(10035)),
    'cookie-no-secure': ('쿠키에 Secure 옵션 없음', Finding.Severity.LOW, ZAP_ALERT.format(10011)),
    'cookie-no-httponly': ('쿠키에 HttpOnly 옵션 없음', Finding.Severity.LOW, ZAP_ALERT.format(10010)),
    'cookie-no-samesite': ('쿠키에 SameSite 옵션 없음', Finding.Severity.LOW, ZAP_ALERT.format(10054)),
    'server-version': ('Server 헤더에 버전 노출', Finding.Severity.LOW, ZAP_ALERT.format(10036)),
    'x-powered-by': ('X-Powered-By 헤더로 기술 노출', Finding.Severity.LOW, ZAP_ALERT.format(10037)),
    'api-cache-allowed': ('API 응답 저장(캐시)을 막지 않음', Finding.Severity.INFO, REST_CHEAT_SHEET),
}


# 브라우저가 그리는 페이지(또는 API 응답)에 있어야 하는 헤더 규칙
PAGE_RULES = {'csp-missing', 'clickjacking-missing', 'nosniff-missing'}
# 도착한 응답의 내용으로 판단하는 규칙. 접속 방식(HTTPS, 인증서)을 보는 규칙은 뺀다.
RESPONSE_RULES = set(RULES) - {'https-not-used', 'http-not-redirected', 'certificate-invalid'}


class RequestFailed(ScanError):
    """주소에 접속하지 못했거나 응답이 없을 때."""


class NotServed(RequestFailed):
    """그 주소로 서비스하지 않는 것으로 볼 수 있을 때. 포트에 연결하지 못했거나(거부, 방화벽의 무응답),
    서버가 응답 없이 연결을 끊었다(예: nginx의 return 444). DNS 같은 네트워크 문제도 여기에 들어온다."""


class CertificateInvalid(Exception):
    """HTTPS 인증서를 믿을 수 없어 접속을 끊었을 때. 칸 실패가 아니라 발견으로 남긴다."""

    def __init__(self, reason, location):
        super().__init__(reason)
        self.reason = reason
        # 인증서 검증에 실패한 주소. http로 등록해 https로 넘어간 뒤 실패하면 등록한 주소와 다르다.
        self.location = location


class HeadersModule(ScanModule):
    key = 'headers'
    label = '보안 헤더'
    kinds = (Target.Kind.DOMAIN, Target.Kind.API)
    # 테스트에서 실제 네트워크 대신 가짜 응답을 넣을 때 쓴다(httpx.MockTransport). None이면 실제로 접속한다.
    transport = None

    def applies_to(self, target):
        # 로컬 개발 서버에는 운영에서 nginx·호스팅이 붙이는 헤더와 HTTPS가 없다. 고칠 수 없는 발견만 쌓이므로 점검하지 않는다.
        return super().applies_to(target) and target.environment != Target.Environment.LOCAL

    def run(self, target, cancelled):
        url = target.config['url'] if target.kind == Target.Kind.DOMAIN else target.config['base_url']
        # 보낸 요청과 받은 응답 헤더 기록. 원본 결과 파일로 남긴다.
        log = []
        # trust_env=False: 컨테이너의 프록시 환경 변수나 .netrc 같은 설정을 읽지 않고 대상에 바로 접속한다.
        # 이동은 직접 따라간다. 다른 사이트로 넘어가는 이동을 막기 위해서다.
        with httpx.Client(
            transport=self.transport, timeout=REQUEST_TIMEOUT, follow_redirects=False, trust_env=False,
            headers={'User-Agent': USER_AGENT},
        ) as client:
            try:
                responses = self.fetch(client, url, log, cancelled)
            except CertificateInvalid as e:
                # 인증서를 믿을 수 없으면 헤더를 받지 못한다. 인증서를 고친 뒤 다시 점검하면 나머지 규칙을 본다.
                findings = [self.finding('certificate-invalid', e.location, e.reason)]
                unchecked_rules = set(RULES) - {'certificate-invalid'}
                # https로 접속하다 난 오류라 'HTTPS를 쓰지 않음'은 확인하지 못한 규칙으로 보여 주지 않는다.
                unchecked = [unchecked_group(
                    'certificate', shown_rules(target, unchecked_rules - {'https-not-used'}),
                    f'인증서를 신뢰할 수 없어 응답 헤더를 받지 못했습니다: {e.location[:FIELD_LIMIT]}',
                )]
                return self.result(url, log, findings, unchecked_rules, unchecked)
            final = responses[-1]
            if final.status_code >= 500:
                # 서버 장애 중의 응답은 실제 페이지가 아니다. 결과로 남기면 안 나온 기존 발견이 '해결됨'으로 바뀌므로 실패로 끝낸다.
                raise ScanError(f'서버가 오류로 응답해 점검하지 못했습니다: {page_location(final.url)} ({final.status_code})')
            findings, unchecked_rules, unchecked = self.check_headers(target, responses)
            findings += self.check_http_redirect(client, responses, log, cancelled)
        return self.result(url, log, findings, unchecked_rules, unchecked)

    def result(self, url, log, findings, unchecked_rules, unchecked):
        raw_output = json.dumps(
            {
                'rules_version': RULES_VERSION,
                'target_url': page_location(httpx.URL(url)),
                'unchecked_rules': sorted(unchecked_rules),
                'requests': log,
            },
            ensure_ascii=False, indent=2,
        ).encode()
        return ModuleResult(
            tool_version=f'selfspar 규칙 {RULES_VERSION} (httpx {httpx.__version__})',
            raw_output=raw_output,
            findings=findings,
            unchecked_rules=unchecked_rules,
            unchecked=unchecked,
        )

    def fetch(self, client, url, log, cancelled):
        """주소에 GET을 보내고 같은 호스트 안의 이동을 따라간다. 지나온 응답 목록을 돌려준다. 마지막이 도착한 페이지다."""
        try:
            host = httpx.URL(url).host
        except (httpx.InvalidURL, UnicodeError):
            # 등록할 때의 주소 검사는 통과했지만 국제화 도메인(xn--...)이 잘못된 경우 등
            raise ScanError('등록한 주소가 올바르지 않습니다. 대상의 주소를 확인하세요.')
        responses = []
        for _ in range(MAX_REDIRECTS + 1):
            response = self.request(client, url, log, cancelled)
            responses.append(response)
            next_url = redirect_url(response)
            # 다른 사이트(예: 외부 로그인 페이지)로는 따라가지 않는다. 그때는 이동 응답을 도착한 페이지로 본다.
            if next_url is None or next_url.host != host:
                return responses
            url = next_url
        raise ScanError(f'주소 이동이 {MAX_REDIRECTS}번을 넘어 멈췄습니다: {page_location(httpx.URL(url))}')

    def request(self, client, url, log, cancelled):
        """GET 하나를 보내고 응답 헤더를 기록한다."""
        # 요청마다 취소를 확인한다. 부를 때마다 worker가 살아 있다는 신호도 남는다.
        if cancelled():
            raise Cancelled()
        location = page_location(httpx.URL(url))
        try:
            # 본문은 읽지 않고 닫는다. 헤더만 보면 되고, 주소가 큰 파일이어도 내려받지 않는다.
            with client.stream('GET', url) as response:
                pass
        except httpx.TimeoutException as e:
            log.append({'url': location, 'error': 'timeout'})
            failure = NotServed if isinstance(e, httpx.ConnectTimeout) else RequestFailed
            raise failure(f'{REQUEST_TIMEOUT}초 안에 응답이 없습니다: {location}')
        except (httpx.InvalidURL, UnicodeError):
            # 이동 주소(Location)의 형식이나 호스트 이름이 잘못되면 httpx가 다음 요청을 준비하다 이 오류를 그대로 내기도 한다.
            raise invalid_location(location, log)
        except httpx.TransportError as e:
            reason = certificate_error(e)
            if reason:
                log.append({'url': location, 'error': reason})
                raise CertificateInvalid(reason, location)
            if isinstance(e, httpx.RemoteProtocolError) and 'location header' in str(e):
                # 이동 주소(Location)를 읽을 수 없으면 httpx가 응답을 넘기기 전에 이 오류를 낸다.
                raise invalid_location(location, log)
            disconnected = isinstance(e, httpx.RemoteProtocolError) and 'Server disconnected' in str(e)
            if disconnected:
                detail = '서버가 응답 없이 연결을 끊음'
            elif isinstance(e, httpx.RemoteProtocolError):
                # 응답 형식 오류 문구에는 받은 헤더 줄이 그대로 들어갈 수 있어서(쿠키 값 등) 정해 둔 문구만 남긴다.
                detail = '응답이 HTTP 형식에 맞지 않음'
            else:
                detail = str(e)
            log.append({'url': location, 'error': detail})
            hint = ''
            if httpx.URL(url).host in LOCAL_HOSTS:
                hint = ' (점검은 worker 컨테이너 안에서 돌아서 localhost가 내 컴퓨터가 아니라 컨테이너 자신입니다.)'
            # NetworkError: 연결 실패(ConnectError)와 연결을 강제로 끊은 경우(ReadError 등)
            failure = NotServed if disconnected or isinstance(e, httpx.NetworkError) else RequestFailed
            raise failure(f'접속하지 못했습니다: {location} ({detail}){hint}')
        log.append({
            'url': location,
            'status': response.status_code,
            'headers': [
                [name, mask_header(name, value, response.url)] for name, value in response.headers.multi_items()
            ],
        })
        return response

    def check_headers(self, target, responses):
        """도착한 페이지의 응답 헤더와, 오는 길에 받은 쿠키를 규칙마다 확인한다.
        (발견 목록, 확인하지 못한 규칙, 화면에 보여 줄 확인하지 못한 규칙 묶음)을 돌려준다."""
        final = responses[-1]
        headers = final.headers
        location = page_location(final.url)
        is_https = final.url.scheme == 'https'
        # 다른 사이트로 넘어가는 이동 응답이면 그 다음 주소. 같은 사이트 안의 이동은 이미 따라왔다.
        next_url = redirect_url(final)
        # 이동(3xx) 응답의 본문은 브라우저가 그리지 않고, 오류(4xx) 응답은 실제 페이지가 아니다. 5xx는 run에서 이미 실패로 끝냈다.
        # ZAP도 기본 설정에서 이런 응답은 아래 표시한 규칙을 보지 않는다.
        is_redirect = 300 <= final.status_code < 400
        is_error = final.status_code >= 400
        content_type = headers.get('content-type', '').split(';')[0].strip().lower()
        csp = ', '.join(headers.get_list('content-security-policy'))
        # 헤더가 두 번 붙어 'DENY, DENY'가 되어도 브라우저는 DENY로 본다.
        # CSP의 frame-ancestors가 X-Frame-Options를 대신한다(ZAP 10020도 frame-ancestors가 있으면 알리지 않는다).
        frame_options = headers.get_list('x-frame-options')
        frame_ok = 'frame-ancestors' in csp.lower() or (
            bool(frame_options)
            and all('deny' in value.lower() or 'sameorigin' in value.lower() for value in frame_options)
        )
        nosniff = headers.get_list('x-content-type-options')
        nosniff_ok = bool(nosniff) and all('nosniff' in value.lower() for value in nosniff)
        findings = []
        # 이 응답으로는 확인할 수 없는 규칙을 원인별로 모은다. 기존 발견을 '해결됨'으로 바꾸지 않게 하고, 화면과 판정에 알린다.
        redirect_rules, error_rules, https_rules = set(), set(), set()

        def add(rule_id, evidence, key=None):
            findings.append(self.finding(rule_id, location, evidence, key))

        # 이 모듈은 스테이징·운영에만 돈다(applies_to). 배포한 서버가 http로 응답하면 오가는 내용이 그대로 보인다.
        # 다른 사이트의 https 주소로 바로 넘기는 응답(예: http://example.com → https://www.example.com)은 괜찮다.
        if not is_https and not (next_url is not None and next_url.scheme == 'https'):
            add('https-not-used', f'{location} 이(가) http로 응답했습니다.')

        # CSP와 클릭재킹 방지는 브라우저가 화면으로 그리는 HTML에만 의미가 있다(OWASP REST 치트시트). JSON 응답에는 보지 않는다.
        if content_type in HTML_TYPES and not is_redirect:
            # ZAP 10038: 이동 응답만 뺀다. 오류 페이지도 HTML이면 본다.
            if not csp:
                report_only = headers.get('content-security-policy-report-only')
                add('csp-missing', 'Content-Security-Policy: (없음)' + (' · Report-Only만 있음' if report_only else ''))
            # ZAP 10020: 이동·오류 응답을 뺀다.
            if not is_error and not frame_ok:
                shown = ', '.join(frame_options) or '(없음)'
                add('clickjacking-missing', f'X-Frame-Options: {shown}, CSP frame-ancestors: (없음)')

        # ZAP 10021: 이동·오류 응답을 뺀다. HTML이 아닌 응답(JSON 등)에도 본다.
        if not is_redirect and not is_error and not nosniff_ok:
            add('nosniff-missing', f'X-Content-Type-Options: {", ".join(nosniff) or "(없음)"}')

        if is_redirect:
            # 다른 사이트로 넘기는 응답에는 볼 페이지가 없다.
            redirect_rules |= PAGE_RULES
        elif is_error and target.kind == Target.Kind.DOMAIN:
            # 웹 페이지 대신 오류(잠깐 막힌 403·429 등)가 왔다. 오류 페이지의 헤더·쿠키는 실제 페이지와 다를 수 있다.
            error_rules |= RESPONSE_RULES
        elif is_error:
            # API 기본 주소는 늘 401·404인 경우가 많다. 전부 확인 못 함으로 두면 고쳐도 해결됨이 되지 않으므로,
            # 헤더가 붙어 있으면 확인한 것으로 보고 없는 규칙만 남긴다.
            if content_type not in HTML_TYPES and not csp:
                error_rules.add('csp-missing')
            if not frame_ok:
                error_rules.add('clickjacking-missing')
            if not nosniff_ok:
                error_rules.add('nosniff-missing')

        # HSTS는 https 응답에만 붙인다. http 응답의 HSTS는 브라우저가 무시한다.
        if is_https:
            hsts = headers.get('strict-transport-security', '')
            max_age = re.search(r'max-age\s*=\s*"?(\d+)', hsts, re.IGNORECASE)
            if not max_age or int(max_age.group(1)) == 0:
                add('hsts-missing', f'Strict-Transport-Security: {hsts or "(없음)"}')
        else:
            # http로 끝났으면 https 응답에서만 보는 규칙은 확인하지 못했다.
            https_rules |= {'hsts-missing', 'cookie-no-secure', 'http-not-redirected'}
            if not any(response.url.scheme == 'https' for response in responses):
                https_rules.add('certificate-invalid')

        server = headers.get('server', '')
        # 이름만(nginx)은 흔해서 두고, 버전(nginx/1.18.0)이 보일 때만 알린다(ZAP 10036의 버전 노출).
        if re.search(r'\d', server):
            add('server-version', f'Server: {server}')
        powered_by = headers.get('x-powered-by')
        if powered_by:
            add('x-powered-by', f'X-Powered-By: {powered_by}')

        # API 응답에는 개인 정보가 들어 있을 수 있어서 공용 PC나 중간 캐시에 남지 않게 no-store를 권한다(OWASP REST 치트시트).
        if target.kind == Target.Kind.API:
            cache_control = headers.get('cache-control', '')
            if 'no-store' not in cache_control.lower():
                add('api-cache-allowed', f'Cache-Control: {cache_control or "(없음)"}')

        findings += self.check_cookies(responses, location)
        unchecked = self.unchecked_groups(
            target, final, next_url, content_type in HTML_TYPES, findings, redirect_rules, error_rules, https_rules,
        )
        return findings, redirect_rules | error_rules | https_rules, unchecked

    def unchecked_groups(self, target, final, next_url, html, findings, redirect_rules, error_rules, https_rules):
        """확인하지 못한 규칙을 원인별 묶음으로 만든다. 규칙 하나는 먼저 나온 원인 하나에만 넣는다.
        이번에 발견으로 나온 규칙은 확인한 것이라 뺀다. 묶음은 원인, 원인 한 줄, 고치는 방법(없으면 빈 문자열)을 담는다."""
        # 상대 서버가 보낸 주소라 아주 길 수 있어서 발견의 위치처럼 자른다.
        location = page_location(final.url)[:FIELD_LIMIT]
        status = final.status_code
        if next_url is not None:
            redirect = (
                f'다른 주소({page_location(next_url)[:FIELD_LIMIT]})로 넘어가 페이지를 볼 수 없었습니다.',
                '로그인 없이 열리는 최종 주소를 대상 주소로 등록하세요.',
            )
        else:
            # 304처럼 다음 주소가 없는 이동 응답
            redirect = (f'{status} 이동 응답이라 페이지를 볼 수 없었습니다: {location}', '')
        if target.kind == Target.Kind.DOMAIN:
            error = (
                f'{status} 오류로 답해 실제 페이지를 볼 수 없었습니다: {location}',
                '로그인 없이 200으로 열리는 주소를 등록하거나, 점검 요청이 차단되지 않았는지 확인하세요.',
            )
        else:
            # API 기본 주소가 늘 401·404인 것은 흔해서 고칠 방법을 안내하지 않는다.
            error = (f'{status} 오류로 답해, 응답에 없는 헤더가 원래 없는 것인지 알 수 없습니다: {location}', '')
            if not html:
                # CSP·클릭재킹은 HTML에만 의미가 있다. JSON 같은 오류 응답이면 200이었어도 보지 않았을 규칙이라 보여 주지 않는다.
                # 이동 응답에서는 빼지 않는다. 넘어간 곳이 무엇을 답하는지 보지 못했다.
                error_rules = error_rules - {'csp-missing', 'clickjacking-missing'}
        causes = [
            ('redirect', redirect_rules, *redirect),
            ('error_response', error_rules, *error),
            ('no_https', https_rules, 'https 응답을 받지 못해 https에서만 보는 규칙을 확인하지 못했습니다.', ''),
        ]
        # 쿠키 규칙은 쿠키마다 따로 본다. 하나가 발견으로 나왔어도 실제 페이지의 다른 쿠키는 확인하지 못했으므로 빼지 않는다.
        done = {finding.rule_id for finding in findings if not finding.rule_id.startswith('cookie-')}
        groups = []
        for reason, rules, message, hint in causes:
            rules = shown_rules(target, rules - done)
            if rules:
                groups.append(unchecked_group(reason, rules, message, hint))
                done |= rules
        return groups

    def check_cookies(self, responses, location):
        """오는 길의 모든 응답이 심은 쿠키의 옵션을 본다. 로그인 쿠키는 이동(302) 응답에서 심는 경우가 많다."""
        findings = []
        seen = set()
        for response in responses:
            for value in response.headers.get_list('set-cookie'):
                name, cookie_value, options = parse_cookie(value)
                # 값이 비었거나 바로 만료되는 쿠키는 지우는 용도라 보지 않는다.
                if not name or not cookie_value or options.get('max-age') == '0' or name in seen:
                    continue
                seen.add(name)
                key = name[:COOKIE_NAME_LIMIT]
                evidence = mask_cookie(value)
                if 'httponly' not in options:
                    findings.append(self.finding('cookie-no-httponly', location, evidence, key))
                # Secure는 https로 받은 쿠키에만 본다. http 응답이면 이미 https-not-used로 알렸다.
                if response.url.scheme == 'https' and 'secure' not in options:
                    findings.append(self.finding('cookie-no-secure', location, evidence, key))
                # 없음, None, 잘못된 값 모두 다른 사이트 요청에 쿠키가 따라갈 수 있다(ZAP 10054).
                if options.get('samesite', '').lower() not in ('lax', 'strict'):
                    findings.append(self.finding('cookie-no-samesite', location, evidence, key))
        return findings

    def check_http_redirect(self, client, responses, log, cancelled):
        """https 주소를 http로 열면 https로 넘어가는지 본다. http 포트가 닫혀 있으면 http로 들어올 길이 없으므로 괜찮다."""
        first, final = responses[0], responses[-1]
        if final.url.scheme != 'https':
            return []
        # 등록한 주소가 http였고 https로 넘어와서 도착했으면 이미 확인했다.
        if first.url.scheme == 'http':
            return []
        # 443이 아닌 포트(예: :8443)는 짝이 되는 http 주소를 알 수 없다.
        if final.url.port is not None:
            return []
        http_url = final.url.copy_with(scheme='http')
        try:
            response = self.request(client, str(http_url), log, cancelled)
        except NotServed:
            # 연결은 되는데 답이 늦거나 형식이 깨진 경우는 넘어가는지 알 수 없으므로 칸을 실패로 끝낸다.
            return []
        # 오류 응답(503 등)도 http로 답한 것이다. https로 넘기지 않았으므로 발견으로 남긴다.
        next_url = redirect_url(response)
        if next_url is not None and next_url.scheme == 'https':
            return []
        evidence = f'{page_location(http_url)} → {response.status_code}'
        if next_url is not None:
            evidence += f' {page_location(next_url)}'
        return [self.finding('http-not-redirected', page_location(http_url), evidence)]

    def finding(self, rule_id, location, evidence, key=None):
        title, severity, reference = RULES[rule_id]
        return FindingData(
            # 같은 대상에서 같은 규칙이면 같은 발견이다. 쿠키 규칙은 쿠키마다 따로다.
            # 주소는 넣지 않는다. 도착한 경로가 바뀌어도(예: /login → /signin) 같은 문제로 본다.
            fingerprint=f'{rule_id}:{key}' if key else rule_id,
            rule_id=rule_id,
            title=(f'{title}: {key}' if key else title)[:TITLE_LIMIT],
            severity=severity,
            location=location[:FIELD_LIMIT],
            evidence=evidence[:EVIDENCE_LIMIT],
            extra={'url': reference},
        )


def shown_rules(target, rules):
    """화면과 판정에 보여 줄 규칙. 그 종류의 대상에 해당하지 않는 규칙(웹의 API 응답 캐시 규칙)은 뺀다."""
    return rules if target.kind == Target.Kind.API else rules - {'api-cache-allowed'}


def unchecked_group(reason, rules, message, hint=''):
    """확인하지 못한 규칙 묶음 하나(ModuleResult.unchecked의 한 줄). 규칙은 심각한 것부터 늘어놓는다.
    규칙의 제목·심각도도 함께 남긴다. 발견처럼 점검할 때의 값을 저장해 두면 화면과 판정이 모듈 코드를 몰라도 된다."""
    order = list(Finding.Severity.values)
    ordered = sorted(rules, key=lambda rule_id: (order.index(RULES[rule_id][1]), rule_id))
    return {
        'reason': reason,
        'message': message,
        'hint': hint,
        'rules': [
            {
                'id': rule_id,
                'title': RULES[rule_id][0],
                'severity': RULES[rule_id][1].value,
                'severity_label': RULES[rule_id][1].label,
            }
            for rule_id in ordered
        ],
    }


def invalid_location(location, log):
    """이동 주소(Location)가 잘못된 응답을 기록하고 낼 오류를 만든다. 주소 값은 비밀이 섞여 있을 수 있어서 남기지 않는다."""
    log.append({'url': location, 'error': 'invalid location header'})
    return RequestFailed(f'이동 주소(Location)가 올바르지 않아 따라갈 수 없습니다: {location}')


def redirect_url(response):
    """이동 응답이면 다음 주소(httpx.URL), 아니면 None. http·https가 아닌 주소로는 이동하지 않는다."""
    location = response.headers.get('location')
    if response.status_code not in REDIRECT_STATUSES or not location:
        return None
    # 이동 응답의 잘못된 주소는 요청 단계에서 이미 걸렀다(request의 invalid_location).
    next_url = response.url.join(location)
    return next_url if next_url.scheme in ('http', 'https') else None


def page_location(url):
    """저장하는 주소. 비밀이 섞일 수 있는 부분은 뺀다.
    아이디·비밀번호(https://user:pass@...), 쿼리(?code=... 같은 일회용 값), # 뒤(#access_token=...),
    경로에 붙은 세션 번호(;jsessionid=...)."""
    url = url.copy_with(username=None, password=None, query=None, fragment=None)
    # url.path는 %3F를 물음표로 풀어 버려서 다시 넣을 수 없다. 풀지 않은 raw_path에서 지운다.
    path = url.raw_path.decode('ascii')
    cleaned = re.sub(r'(;|%3B)jsessionid(=|%3D)[^/]*', '', path, flags=re.IGNORECASE)
    if cleaned != path:
        url = url.copy_with(raw_path=cleaned.encode('ascii'))
    return str(url)


def certificate_error(error):
    """접속 오류의 원인이 인증서 검증 실패면 그 이유(예: certificate has expired), 아니면 빈 문자열.
    httpx 오류 → httpcore 오류 → ssl 오류 순서로 원인이 이어져 있다."""
    seen = 0
    while error is not None and seen < 10:
        if isinstance(error, ssl.SSLCertVerificationError):
            return error.verify_message or str(error)
        error = error.__cause__ or error.__context__
        seen += 1
    return ''


def parse_cookie(value):
    """Set-Cookie 값을 (이름, 값, {옵션 이름(소문자): 옵션 값})으로 나눈다."""
    first, *attributes = value.split(';')
    name, _, cookie_value = first.partition('=')
    options = {}
    for attribute in attributes:
        option, _, option_value = attribute.strip().partition('=')
        if option:
            options[option.lower()] = option_value.strip()
    return name.strip(), cookie_value.strip(), options


def mask_cookie(value):
    """쿠키 값은 로그인 세션일 수 있어서 가리고, 이름과 옵션만 남긴다. 예: sessionid=***; Path=/; HttpOnly"""
    first, separator, attributes = value.partition(';')
    name, equals, _ = first.partition('=')
    # '='가 없으면(Set-Cookie: abc123) 브라우저는 전체를 값으로 본다. 이름이 없으니 통째로 가린다.
    if not equals:
        return f'***{separator}{attributes}'
    return f'{name.strip()}=***{separator}{attributes}'


def mask_header(name, value, base_url):
    """원본 결과 파일에 남길 응답 헤더 값. 쿠키·토큰 값은 가리고, 이동 주소는 비밀이 섞일 수 있는 부분을 뺀다.
    base_url: 이 응답의 주소. 상대 주소로 온 이동 주소를 전체 주소로 바꿀 때 쓴다."""
    if name == 'set-cookie':
        return mask_cookie(value)
    if name in URL_HEADERS or any(word in name for word in SECRET_HEADER_WORDS):
        return '***'
    if name == 'location':
        try:
            return page_location(base_url.join(value))
        except httpx.InvalidURL:
            # 이동이 아닌 응답(200, 201 등)의 Location은 httpx가 검사하지 않아 잘못된 주소가 올 수 있다.
            return '***'
    return value
