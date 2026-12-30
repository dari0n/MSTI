"""Bounded official change indexes. Never follow URLs supplied by an index."""

import hashlib
import json
from contextlib import aclosing

OSV_INDEX = "https://storage.googleapis.com/osv-vulnerabilities/modified_id.csv"
CVE_INDEX = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/deltaLog.json"
MAX_BYTES = 8_000_000
WINDOW = 1000
BATCH = 20


async def chunks(client, url):
    async with client.stream("GET", url, headers={"Accept": "*/*"}) as response:
        response.raise_for_status()
        size = 0
        async for chunk in response.aiter_text(chunk_size=65536):
            size += len(chunk)
            if size > MAX_BYTES:
                raise ValueError("Change index exceeded read limit")
            yield chunk


async def osv(client):
    tail = ""
    async with aclosing(chunks(client, OSV_INDEX)) as stream:
        async for chunk in stream:
            *lines, tail = (tail + chunk).split("\n")
            for line in lines:
                stamp, _, path = line.partition(",")
                yield path.strip().split("/")[-1], stamp
    stamp, _, path = tail.partition(",")
    yield path.strip().split("/")[-1], stamp


async def cve(client):
    # Decode complete groups from the newest end of the large deltaLog array.
    decoder = json.JSONDecoder()
    buf = ""
    async with aclosing(chunks(client, CVE_INDEX)) as stream:
        async for chunk in stream:
            buf += chunk
            while True:
                buf = buf.lstrip(" \t\r\n[,")
                if buf.startswith("]"):
                    return
                try:
                    group, end = decoder.raw_decode(buf)
                except json.JSONDecodeError:
                    break
                buf = buf[end:]
                for item in group["new"] + group["updated"]:
                    yield item["cveId"], item.get("dateUpdated") or group["fetchTime"]
    raise ValueError("Incomplete CVE delta log")


async def redhat(client):
    from app.connectors.builtin import RedHatConnector, fetch_json

    rows, _, _ = await fetch_json(
        client, RedHatConnector.endpoint + ".json", params={"page": 1, "per_page": WINDOW}
    )
    for row in rows:
        digest = hashlib.sha256(json.dumps(row, sort_keys=True).encode()).hexdigest()
        yield row["CVE"], digest


async def changes(client, index):
    from app.connectors.builtin import CVE_ID_PATTERN, ConnectorError

    result = {}
    async with aclosing(index(client)) as rows:
        async for key, stamp in rows:
            if CVE_ID_PATTERN.fullmatch(key) and stamp:
                result.setdefault(key.upper(), stamp)
                if len(result) >= WINDOW:
                    break
    if not result:
        raise ConnectorError("No CVEs in change index")
    return result
