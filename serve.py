#!/usr/bin/env python3
from livereload import Server

serve = Server()
serve.watch("*.html")
serve.serve()
