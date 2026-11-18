"""Run with python main.py. Android entry point is the same file."""
import os
os.environ.setdefault('KIVY_NO_ARGS', '1')
os.environ.setdefault('KIVY_NO_FILELOG', '1')
from kivy.config import Config
Config.set('input', 'mouse', 'mouse,disable_multitouch')
from sfera.ui import SferaApp

if __name__ == '__main__':
    SferaApp().run()
