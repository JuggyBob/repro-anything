# Bundled o200k_base vocabulary

`o200k_base.tiktoken` is bundled for offline, deterministic token accounting.

- Official source: https://openaipublic.blob.core.windows.net/encodings/o200k_base.tiktoken
- Official SHA-256: `446a9538cb6c348e3516120d7c08b09f57c36495e2acfffe59a5bf8b0cfb1a2d`
- Exact byte length: `3613922`
- Retrieval mirror used by the build agent: https://raw.githubusercontent.com/tryAGI/Tiktoken/main/data/o200k_base.tiktoken

The product never downloads this file. Runtime initialization verifies the embedded bytes against the official SHA-256 before parsing.
