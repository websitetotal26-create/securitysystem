from pathlib import Path

from supabase import create_client


class LocalStorage:
    def __init__(self, root):
        self.root = Path(root).resolve()
        self.root.mkdir(parents=True, exist_ok=True)

    def _object_path(self, path):
        parts = path.split("/")
        if not parts or any(part in {"", ".", ".."} for part in parts):
            raise ValueError("Invalid storage object path.")
        target = self.root.joinpath(*parts).resolve()
        if self.root not in target.parents:
            raise ValueError("Storage object path is outside the configured directory.")
        return target

    def upload(self, path, data):
        target = self._object_path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("xb") as stored_file:
            stored_file.write(data)

    def download(self, path):
        return self._object_path(path).read_bytes()

    def delete(self, path):
        self._object_path(path).unlink()


class SupabaseStorage:
    def __init__(self, url, service_role_key, bucket):
        if not url or not service_role_key:
            raise RuntimeError("SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY must be configured.")
        self.client = create_client(url, service_role_key)
        self.bucket = bucket

    def upload(self, path, data):
        self.client.storage.from_(self.bucket).upload(
            path,
            data,
            file_options={"content-type": "application/octet-stream", "upsert": "false"},
        )

    def download(self, path):
        return self.client.storage.from_(self.bucket).download(path)

    def delete(self, path):
        self.client.storage.from_(self.bucket).remove([path])
