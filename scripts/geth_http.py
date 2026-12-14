import http.client


class EntityError(RuntimeError):
    def __init__(self, message, prefix=None):
        super().__init__(message)
        self.prefix = prefix



class HeaderReader:
    def __init__(self, stream):
        self.stream = stream
        self.complete = False
        self.status_read = False

    def readline(self, *args):
        line = self.stream.readline(*args)
        if line and (not line.endswith(b'\r\n') or b'\r' in line[:-2] or b'\n' in line[:-2]):
            raise http.client.HTTPException('malformed HTTP physical line')
        if self.status_read and line == b'\r\n':
            self.complete = True
        self.status_read = True
        return line

    def __getattr__(self, name):
        return getattr(self.stream, name)


class StrictHTTPResponse(http.client.HTTPResponse):
    def _read_status(self):
        version, status, reason = super()._read_status()
        if 100 <= status < 200:
            raise http.client.HTTPException('interim HTTP responses are unsupported')
        return version, status, reason

    def begin(self):
        if self.headers is not None:
            return
        reader = HeaderReader(self.fp)
        self.fp = reader
        super().begin()
        if not reader.complete:
            raise http.client.HTTPException('incomplete HTTP headers')
        if self.headers.defects:
            raise http.client.HTTPException('malformed HTTP headers: ' + str(self.headers.defects))
        self.fp = reader.stream

def read_entity(response, limit):
    headers = response.getheaders()
    lengths = [value.strip() for name, value in headers if name.lower() == 'content-length']
    transfers = [value.strip().lower() for name, value in headers if name.lower() == 'transfer-encoding']
    if len(lengths) > 1 or len(transfers) > 1 or lengths and transfers:
        raise EntityError('conflicting HTTP framing')
    if lengths and (not lengths[0].isascii() or not lengths[0].isdigit()):
        raise EntityError('invalid Content-Length')
    if transfers:
        raise EntityError('unsupported Transfer-Encoding')
    if lengths and len(lengths[0].lstrip('0')) > len(str(limit)):
        raise EntityError('HTTP entity exceeds limit')
    length = int(lengths[0].lstrip('0') or '0') if lengths else None
    if response.status in (204, 304):
        if transfers or length not in (None, 0):
            raise EntityError('invalid bodyless response framing')
        return b''
    if length is None and not transfers:
        raise EntityError('EOF-delimited HTTP entity is ambiguous')
    if length is not None and length > limit:
        raise EntityError('HTTP entity exceeds limit')
    try:
        if length is not None:
            data = response.read(limit + 1)
            if len(data) != length or response.length != 0:
                raise EntityError('short HTTP entity', data[:limit])
            return data
    except http.client.IncompleteRead as error:
        raise EntityError('short HTTP entity', error.partial[:limit]) from error
    except (OSError, http.client.HTTPException) as error:
        raise EntityError(type(error).__name__ + ': ' + str(error)) from error
