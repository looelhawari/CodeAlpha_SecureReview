"""Entry: `python -m server`"""
import os

from server.app import app

if __name__ == "__main__":
    host = os.getenv("VULNHUNTER_WEB_HOST", "127.0.0.1")
    port = int(os.getenv("VULNHUNTER_WEB_PORT", "5067"))
    app.run(host=host, port=port, debug=False)
