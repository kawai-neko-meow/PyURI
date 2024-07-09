import urllib.parse
import dataclasses
import ipaddress


_hexdig = '0123456789ABCDEFabcdef'
_hextobyte = {(a + b).encode(): bytes.fromhex(a + b)
                      for a in _hexdig for b in _hexdig}

def percent_decode(string: str, unsafe=b"") -> str:
    """percent_decode(b'abc%20def') -> b'abc def'."""
    if not string:
        return ''
    bits = string.encode().split(b'%')
    if len(bits) == 1:
        return string
    res = [bits[0]]
    append = res.append
    for item in bits[1:]:
        try:
            ch = _hextobyte[item[:2]]
            if ch in unsafe:
                raise KeyError()
            append(ch)
            append(item[2:])
        except KeyError:
            append(b'%')
            append(item)
    return b''.join(res).decode()


_ALWAYS_SAFE_S = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-~'


class _Quoter(dict):
    def __init__(self, safe: bytes):
        self.safe = frozenset(safe)

    def __missing__(self, b: int):
        res = chr(b) if b in self.safe else '%{:02X}'.format(b)
        self[b] = res
        return res


def percent_encode(string: str, safe: str = '') -> str:
    if not string:
        return ''

    safe += _ALWAYS_SAFE_S
    safeb = safe.encode('ascii', 'ignore')
    sp = string.encode()
    if not sp.rstrip(safeb):
        return string

    return ''.join(map(_Quoter(safeb).__getitem__, sp))


def remove_dot_segments(path: str) -> str:
    res = []

    while path:
        if path.startswith('../'):
            path = path[3:]
        elif path.startswith('./'):
            path = path[2:]
        elif path.startswith('/./'):
            path = '/' + path[3:]
        elif path == '/.':
            path = '/'
        elif path.startswith('/../'):
            path = '/' + path[4:]
            if res:
                res.pop()
        elif path == '/..':
            path = '/'
            if res:
                res.pop()
        elif path in {'.', '..'}:
            path = ''
        else:
            i = path.find('/', int(path.startswith('/')))
            if i == -1:
                res.append(path)
                path = ''
            else:
                res.append(path[0:i])
                path = path[i:]

    return ''.join(res)


class Query(dict[str | None, tuple[str, ...]]):
    def __init__(self, str, parsed: dict[str | None, list[str]]):
        super().__init__(((k, tuple(v)) for k, v in parsed.items()))
        self._str = str

    def to_string(self):
        return self._str

    def get_one(self, name=None, default=None, *, first=False):
        values = self.get(name)
        if values is None:
            return default
        return values[-(not first)]

    @classmethod
    def parse(cls, qs: str, sep='&', vsep='=') -> 'Query':
        res: dict[str, list[str]] = {}
        for item in qs.split(sep):
            if vsep in item:
                name, item = item.split(vsep, 1)
                name = percent_decode(name)
            else:
                name = None
            res.setdefault(name, []).append(percent_decode(item))

        qs = percent_decode(qs, (sep + vsep).encode('ascii'))
        return cls(qs, res)


_SCHEME_CHARS = ('abcdefghijklmnopqrstuvwxyz'
                    'ABCDEFGHIJKLMNOPQRSTUVWXYZ'
                    '0123456789'
                    '+-.')


def split_uri(uri: str, allow_fragment=True, allow_params=False):
    scheme = None
    i = uri.find(':')
    if i > 0 and uri[0].isascii() and uri[0].isalpha():
        for c in uri[:i]:
            if c not in _SCHEME_CHARS:
                break
        else:
            scheme, uri = uri[:i].lower(), uri[i+1:]

    authitory = None
    if uri.startswith('//'):
        delim = len(uri)   # position of end of domain part of url, default is end
        for c in '/?#':    # look for delimiters; the order is NOT important
            wdelim = uri.find(c, 2)        # find first of this delim
            if wdelim >= 0:                    # if found
                delim = min(delim, wdelim)     # use earliest delim position
        authitory, uri = uri[2:delim], uri[delim:]   # return (domain, rest)

    fragment = None
    if allow_fragment and '#' in uri:
        uri, fragment = uri.split('#', 1)

    query_string = None
    if '?' in uri:
        uri, query_string = uri.split('?', 1)

    params = None
    if allow_params and ';' in uri:
        uri, params = uri.split(';', 1)

    return scheme, authitory, uri, params, query_string, fragment


def _merge(base: 'URI', path: str):
    if (base.authitory is not None and not base.path) or '/' not in base.path:
        return "/" + path
    return base.path.rsplit('/', 1)[0] + "/" + path


@dataclasses.dataclass(frozen=True)
class IPvFuture:
    version: int
    data: str


@dataclasses.dataclass(frozen=True)
class Authitory:
    authitory: str

    userinfo: str | None
    username: str | None
    password: str | None
    hostname: str  # original host
    host: ipaddress.IPv6Address | ipaddress.IPv4Address | str | IPvFuture
    port: int | None

    @classmethod
    def parse(cls, authitory: str, *, default_port = None):
        host = authitory
        authitory = percent_decode(authitory, b'@:/?#')

        userinfo = username = password = None
        if '@' in host:
            userinfo, host = host.rsplit('@', 1)

            if ':' in userinfo:
                username, password = userinfo.split(':', 1)
                password = percent_decode(password)

            userinfo = percent_decode(userinfo)
            if username is None:
                username = userinfo

        port_part = ''
        if host.startswith('['):
            if ']' not in host:
                raise ValueError("Invalid IPv6 URL")

            host, _, last = host[1:].partition(']')
            hostname = '[' + host.lower() + ']'

            if last:
                if last[0] != ':' :
                    raise ValueError("Invalid IPv6 URL")

                port_part = last[1:]

            if host.startswith('v'):
                if '.' not in host:
                    raise ValueError("Invalid IPvFuture URL")

                version, host = host[1:].split('.', 1)
                # if not version.ishex():  # TODO
                #     raise ValueError("Invalid IPvFuture URL")

                version = int(version, 16)
                host = IPvFuture(version, host)
            else:
                host = ipaddress.IPv6Address(host)

        else:
            if ':' in host:
                host, port_part = host.rsplit(':', 1)

            host = host.lower()
            hostname = host

            try:
                host = ipaddress.IPv4Address(host)
            except ipaddress.AddressValueError:
                host = percent_decode(host)  # IPv4/domain

        port = default_port
        if port_part:
            if not port_part.isdigit():
                raise ValueError("Invalid port")
            port = int(port_part, 10)

        return cls(authitory=authitory, userinfo=userinfo, username=username, password=password, hostname=hostname, host=host, port=port)

    def to_string(self):
        res = []
        if self.userinfo is not None:
            res.append(percent_encode(self.userinfo))
            res.append('@')
        res.append(self.hostname)
        if self.port is not None:
            res.append(':')
            res.append(str(self.port))
        return ''.join(res)


@dataclasses.dataclass(frozen=True)
class URI:
    scheme: str
    authitory: Authitory | None
    path: str
    params: Query | None
    query: Query | None
    fragment: str | None

    @classmethod
    def parse(cls, uri: str, base: 'URI | None' = None, *, strict=True, allow_fragment=True, allow_params=False, default_port: 'int | None | callable[[str], int | None]' = None) -> 'URI':
        if base is not None and not isinstance(base, URI):
            base = cls.parse(base, strict=strict, default_port=default_port)

        scheme, authitory, path, param_string, query_string, fragment = split_uri(uri, allow_fragment=allow_fragment, allow_params=allow_params)

        if authitory is not None:
            if callable(default_port):
                default_port = default_port(scheme)
            authitory = Authitory.parse(authitory, default_port=default_port)

        if scheme is None or (not strict and base is not None and scheme == base.scheme):
            if base is None:
                raise ValueError("Relative-ref URI without base")

            scheme = base.scheme

            if authitory is not None or path.startswith('/'):
                path = remove_dot_segments(path)

            elif path:
                path = _merge(base, path)
                path = remove_dot_segments(path)

            elif query_string is not None:
                path = base.path
            else:
                path = base.path
                query_string = base.query_string

            if authitory is None:
                authitory = base.authitory
        else:
            path = remove_dot_segments(path)

        if path is not None:
            path = percent_decode(path, b"/")

        query = None
        if query_string is not None:
            query = Query.parse(query_string)

        params = None
        if param_string is not None:
            params = Query.parse(param_string, sep=';')

        if fragment is not None:
            fragment = percent_decode(fragment)

        return cls(scheme=scheme, authitory=authitory, path=path, params=params, query=query, fragment=fragment)

    def to_string(self):
        res = []
        if self.scheme is not None:
            res.append(self.scheme)
            res.append(':')

        if self.authitory is not None:
            res.append('//')
            res.append(self.authitory.to_string())

        res.append(percent_encode(self.path))

        if self.params is not None:
            res.append(';')
            res.append(self.params.to_string())

        if self.query is not None:
            res.append('?')
            res.append(self.query.to_string())

        if self.fragment is not None:
            res.append('#')
            res.append(percent_encode(self.fragment, "?/@:!$&'()*+,;="))

        return ''.join(res)


if __name__ == '__main__':
    print(URI.parse("http+mac://EF-FE-A3-03-07/").to_string())
