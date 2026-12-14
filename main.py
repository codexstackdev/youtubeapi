import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import shutil
import tempfile
import threading
import time
from pathlib import Path
from urllib.parse import urlencode, urlsplit
from urllib.request import urlopen

import yt_dlp
from fastapi import Depends, FastAPI, HTTPException, Request, Security
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.security import APIKeyHeader
from pydantic import BaseModel, ConfigDict, Field
from starlette.background import BackgroundTask
from dotenv import load_dotenv

load_dotenv()

REQUIRE_API_KEY = os.getenv("REQUIRE_API_KEY", "1") == "1"
KEY_HASHES = [h.strip().lower() for h in os.getenv("API_KEY_HASHES", "").split(",") if h.strip()]
MAX_CONCURRENT = int(os.getenv("MAX_CONCURRENT", "3"))
MAX_PLAYLIST = int(os.getenv("MAX_PLAYLIST", "100"))
MAX_DURATION = int(os.getenv("MAX_DURATION_SEC", "900"))
MAX_FILE_MB = int(os.getenv("MAX_FILE_MB", "100"))

LINK_TTL = int(os.getenv("LINK_TTL_SEC", "600"))
MAX_LINKS = int(os.getenv("MAX_LINKS", "20"))
PUBLIC_URL = os.getenv("PUBLIC_URL") or os.getenv("RENDER_EXTERNAL_URL")

ONE_TIME_TTL = int(os.getenv("ONE_TIME_TTL_SEC", "300"))
MAX_ONE_TIME = int(os.getenv("MAX_ONE_TIME_KEYS", "1000"))
ALLOWED_ORIGIN = os.getenv("ALLOWED_ORIGIN")

ALLOWED_HOSTS = {
    "youtube.com", "www.youtube.com", "m.youtube.com", "music.youtube.com",
    "youtu.be", "soundcloud.com", "www.soundcloud.com", "m.soundcloud.com",
}
ALLOWED_EXTRACTORS = ["youtube.*", "soundcloud.*"]

log = logging.getLogger("ytapi")

if REQUIRE_API_KEY and not KEY_HASHES:
    raise RuntimeError("Set API_KEY_HASHES (see README.md)")

api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)
_slots = threading.BoundedSemaphore(MAX_CONCURRENT)


_one_time: dict[str, float] = {}
_one_time_lock = threading.Lock()


def sha256(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def require_master_key(key: str | None = Security(api_key_header)) -> None:
    if not REQUIRE_API_KEY:
        return
    digest = sha256(key or "")
    matches = [hmac.compare_digest(digest.encode(), h.encode()) for h in KEY_HASHES]
    if not key or not any(matches):
        raise HTTPException(401, "Invalid or missing API key")


def require_api_key(key: str | None = Security(api_key_header)) -> None:
    if not REQUIRE_API_KEY:
        return
    with _one_time_lock:
        expires = _one_time.pop(sha256(key or ""), None)
    if expires is None or expires < time.monotonic():
        raise HTTPException(401, "Key is invalid, expired or already used")


def acquire_slot():
    if not _slots.acquire(blocking=False):
        raise HTTPException(503, "Server busy, retry shortly", headers={"Retry-After": "10"})


def validate_url(url: str) -> str:
    try:
        p = urlsplit(url)
        ok = (
            p.scheme == "https"
            and p.hostname in ALLOWED_HOSTS
            and p.port is None
            and p.username is None
            and p.password is None
            and "\\" not in url
            and url.isprintable()
        )
    except ValueError:
        ok = False
    if not ok:
        raise HTTPException(400, "Only https YouTube and SoundCloud URLs are allowed")
    return url


def base_opts() -> dict:
    return {
        "quiet": True,
        "no_warnings": True,
        "noprogress": True,
        "socket_timeout": 15,
        "retries": 2,
        "cachedir": False,
        "allowed_extractors": ALLOWED_EXTRACTORS,
    }


def track_info(e: dict, stream: bool = False) -> dict:
    data = {
        "id": e.get("id"),
        "title": e.get("title"),
        "artist": e.get("artist") or e.get("uploader") or e.get("channel"),
        "duration": e.get("duration"),
        "url": e.get("webpage_url") or e.get("url"),
        "thumbnail": e.get("thumbnail") or (e.get("thumbnails") or [{}])[-1].get("url"),
    }
    if stream:
        data["audio_url"] = e.get("url")
        data["ext"] = e.get("ext")
    return data


NOISE = re.compile(r"\s*[\(\[][^\)\]]*\b(official|lyrics?|visuali[sz]er|audio|video|MV)\b[^\)\]]*[\)\]]", re.I)


def plain(text: str) -> str:
    text = re.sub(r"[\(\[].*?[\)\]]|\b(feat|ft)\b\.?.*", "", (text or "").casefold())
    return re.sub(r"[\W_]+", "", text)


def find_album(artist: str, song: str) -> str | None:
    if not plain(artist) or not plain(song):
        return None
    query = urlencode({"term": f"{artist} {song}", "entity": "song", "limit": 10})
    try:
        with urlopen(f"https://itunes.apple.com/search?{query}", timeout=5) as resp:
            results = json.load(resp).get("results", [])
    except (OSError, ValueError) as exc:
        log.warning("album lookup failed: %s", exc)
        return None
    for r in results:
        found = plain(r.get("artistName"))
        if plain(r.get("trackName")) == plain(song) and found and (found in plain(artist) or plain(artist) in found):
            return r.get("collectionName")
    return None


class MusicTags(yt_dlp.postprocessor.PostProcessor):

    def run(self, info):
        title = NOISE.sub("", info.get("title") or "").strip()
        artist = info.get("artist") or ", ".join(info.get("artists") or [])
        song = info.get("track")
        if not song:
            left, sep, right = title.partition(" - ")
            if sep:
                artist, song = artist or left.strip(), right.strip()
            else:
                song = title
        if not artist:
            artist = (info.get("uploader") or info.get("channel") or "").removesuffix(" - Topic")
        info["track"] = song
        info["artist"] = artist
        info["artists"] = [artist] if artist else []
        if not info.get("album"):
            album = find_album(artist, song)
            if album:
                info["album"] = album
        return [], info


SHOW_DOCS = not REQUIRE_API_KEY or os.getenv("ENABLE_DOCS") == "1"
app = FastAPI(
    title="yt-dlp API",
    docs_url="/docs" if SHOW_DOCS else None,
    redoc_url=None,
    openapi_url="/openapi.json" if SHOW_DOCS else None,
)


if ALLOWED_ORIGIN:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=[ALLOWED_ORIGIN],
        allow_methods=["POST"],
        allow_headers=["X-API-Key", "Content-Type"],
    )


class ExtractRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    url: str = Field(max_length=500)
    playlist: bool = False
    limit: int = Field(default=50, ge=1)


class DownloadRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    url: str = Field(max_length=500)


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/keys", dependencies=[Depends(require_master_key)])
def create_key():
    key = secrets.token_urlsafe(32)
    now = time.monotonic()
    with _one_time_lock:
        for digest in [d for d, expires in _one_time.items() if expires < now]:
            del _one_time[digest]
        if len(_one_time) >= MAX_ONE_TIME:
            raise HTTPException(503, "Too many unused keys, retry later")
        _one_time[sha256(key)] = now + ONE_TIME_TTL
    return {"api_key": key, "expires_in": ONE_TIME_TTL}


@app.post("/extract", dependencies=[Depends(require_api_key)])
def extract(req: ExtractRequest):
    url = validate_url(req.url)
    limit = min(req.limit, MAX_PLAYLIST)
    opts = base_opts() | {
        "format": "bestaudio/best",
        "noplaylist": not req.playlist,
        "extract_flat": "in_playlist",
        "playlistend": limit if req.playlist else 1,
    }

    acquire_slot()
    try:
        with yt_dlp.YoutubeDL(opts) as ydl:
            info = ydl.extract_info(url, download=False)
    except yt_dlp.utils.DownloadError as exc:
        log.warning("extract failed: %s", exc)
        raise HTTPException(422, "Could not extract that URL")
    finally:
        _slots.release()

    if info.get("_type") == "playlist":
        if not req.playlist:
            raise HTTPException(400, 'This is a playlist: send "playlist": true')
        tracks = [track_info(e) for e in info.get("entries") or [] if e][:limit]
        return {"type": "playlist", "title": info.get("title"), "count": len(tracks), "tracks": tracks}

    return {"type": "track", **track_info(info, stream=True)}


def make_mp3(url: str) -> tuple[str, Path, str]:
    acquire_slot()
    tmp = tempfile.mkdtemp(prefix="ytapi-")
    success = False
    try:
        def check(info, *, incomplete=False):
            if info.get("is_live"):
                return "live streams are not allowed"
            if not incomplete:
                duration = info.get("duration")
                if not duration or duration > MAX_DURATION:
                    return "track too long or duration unknown"
            return None

        opts = base_opts() | {
            "format": "bestaudio/best",
            "noplaylist": True,
            "playlist_items": "0",
            "max_filesize": MAX_FILE_MB * 1024 * 1024,
            "match_filter": check,
            "outtmpl": os.path.join(tmp, "%(id)s.%(ext)s"),
            "writethumbnail": True,
            "postprocessors": [
                {"key": "FFmpegThumbnailsConvertor", "format": "png", "when": "before_dl"},
                {"key": "FFmpegExtractAudio", "preferredcodec": "mp3", "preferredquality": "192"},
                {"key": "FFmpegMetadata", "add_metadata": True},
                {"key": "EmbedThumbnail"},
            ],
            "postprocessor_args": {
                "thumbnailsconvertor+ffmpeg_o": ["-vf", "crop='min(iw,ih)':'min(iw,ih)'"],
            },
        }
        with yt_dlp.YoutubeDL(opts) as ydl:
            ydl.add_post_processor(MusicTags(), when="pre_process")
            info = ydl.extract_info(url, download=True) or {}

        files = list(Path(tmp).glob("*.mp3"))
        if not files:
            raise HTTPException(422, "Nothing downloaded (playlist, live, too long or too large)")

        name = yt_dlp.utils.sanitize_filename(
            " - ".join(x for x in (info.get("artist"), info.get("track")) if x) or files[0].stem
        ) + ".mp3"
        success = True
        return tmp, files[0], name
    except yt_dlp.utils.DownloadError as exc:
        log.warning("download failed: %s", exc)
        raise HTTPException(422, "Could not download that URL")
    finally:
        _slots.release()
        if not success:
            shutil.rmtree(tmp, ignore_errors=True)


def send_mp3(path: Path, name: str, **kwargs) -> FileResponse:
    return FileResponse(path, media_type="audio/mpeg", filename=name, **kwargs)


@app.post("/download", dependencies=[Depends(require_api_key)])
def download(req: DownloadRequest):
    tmp, path, name = make_mp3(validate_url(req.url))
    return send_mp3(path, name, background=BackgroundTask(shutil.rmtree, tmp, ignore_errors=True))


_links: dict[str, tuple[str, Path, str]] = {}


for leftover in Path(tempfile.gettempdir()).glob("ytapi-*"):
    shutil.rmtree(leftover, ignore_errors=True)


def remove_link(token: str) -> None:
    item = _links.pop(token, None)
    if item:
        shutil.rmtree(item[0], ignore_errors=True)


@app.post("/link", dependencies=[Depends(require_api_key)])
def link(req: DownloadRequest, request: Request):
    url = validate_url(req.url)
    if len(_links) >= MAX_LINKS:
        raise HTTPException(503, "Too many files waiting, retry later")
    tmp, path, name = make_mp3(url)
    token = secrets.token_urlsafe(32)
    _links[token] = (tmp, path, name)
    timer = threading.Timer(LINK_TTL, remove_link, args=[token])
    timer.daemon = True
    timer.start()
    base = (PUBLIC_URL or str(request.base_url)).rstrip("/")
    return {"download_url": f"{base}/files/{token}", "filename": name, "expires_in": LINK_TTL}

@app.get("/files/{token}")
def get_file(token: str):
    item = _links.get(token)
    if not item:
        raise HTTPException(404, "Link expired or not found")
    return send_mp3(item[1], item[2])