from aegis.dashboard import serve
from aegis.config import Config

cfg = Config.load()
serve(cfg, host="0.0.0.0", port=8788,
      auth_user="testing@123567", auth_password="ASBNHF", read_only=True)