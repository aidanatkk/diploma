import os
import time
import threading
from pathlib import Path
from kivy.config import Config
from kivy.utils import platform, get_color_from_hex as hexcolor
if platform not in ('android', 'ios'):
    Config.set('graphics', 'width', '420')
    Config.set('graphics', 'height', '840')
from kivy.app import App
from kivy.clock import Clock
from kivy.core.window import Window
from kivy.core.image import Image as CoreImage
from kivy.graphics import Color, RoundedRectangle, Line
from kivy.metrics import dp, sp
from kivy.properties import ListProperty
from kivy.uix.behaviors import ButtonBehavior
from kivy.uix.boxlayout import BoxLayout
from kivy.uix.floatlayout import FloatLayout
from kivy.uix.label import Label
from kivy.uix.image import Image
from kivy.uix.gridlayout import GridLayout
from kivy.uix.modalview import ModalView
from kivy.uix.scrollview import ScrollView
from kivy.uix.textinput import TextInput
from kivy.uix.widget import Widget
from .passwords import PASSWORD_HINT, valid_new_password
from .model import ROOT, STUDIES, study_for, new_response, validate_answer
from .storage import Vault
from .crypto import AndroidCipher, desktop_cipher, device_cipher
from .sync import account_request, send_response, validate_url

INK = hexcolor('#f7f5e9')
MUTED = hexcolor('#c5c7b9')
CANVAS = hexcolor('#1d1e1b')
PANEL = hexcolor('#31322e')
SOFT = hexcolor('#40423b')
LIME = hexcolor('#d8fa89')


class Surface(BoxLayout):
    fill = ListProperty(PANEL)

    def __init__(self, radius=24, **kw):
        super().__init__(**kw)
        with self.canvas.before:
            self.colour = Color(*self.fill)
            self.shape = RoundedRectangle(pos=self.pos, size=self.size, radius=[dp(radius)])
        self.bind(pos=self._paint, size=self._paint, fill=self._paint)

    def _paint(self, *args):
        self.colour.rgba = self.fill
        self.shape.pos, self.shape.size = self.pos, self.size


class Pill(ButtonBehavior, Surface):
    def __init__(self, text, action, fill=LIME, colour=None, height=48, **kw):
        super().__init__(fill=fill, radius=25, size_hint_y=None, height=dp(height), **kw)
        self.caption = Label(text=text, color=colour or (CANVAS if fill == LIME else INK), font_size=sp(13), shorten=True,
                             shorten_from='right')
        self.add_widget(self.caption)
        self.bind(on_release=lambda *_: action())


class Artwork(Widget):
    def __init__(self, source, **kw):
        super().__init__(**kw)
        with self.canvas:
            Color(1, 1, 1, 1)
            self.shape = RoundedRectangle(pos=self.pos, size=self.size, radius=[dp(22)], source=str(source))
        self.bind(pos=self._paint, size=self._paint)

    def _paint(self, *_):
        self.shape.pos, self.shape.size = self.pos, self.size


ASSETS = ROOT / 'appdata'


def study_art(study, wide=False):
    names = {'city': 'field-city-wide' if wide else 'field-city', 'digital': 'field-waves'}
    image = ASSETS / (names.get(study['id'], study['id']) + '.png')
    return image if image.is_file() else ASSETS / 'field-waves.png'


class StudyCard(ButtonBehavior, FloatLayout):
    def __init__(self, study, completed, action):
        super().__init__()
        cover = ASSETS / f"cover-{study['id']}.png"
        self.add_widget(Artwork(cover if cover.is_file() else study_art(study),
                                pos_hint={'x': 0, 'y': 0}))
        display_title = {'Life in our city': 'Life in\nour city', 'Digital habits': 'Digital\nhabits'}.get(study['title'], study['title'])
        title = text(display_title, 24)
        title.size_hint = (.78, None)
        title.pos_hint = {'x': .08, 'top': .94}
        self.add_widget(title)
        count = text(f"{completed} / {study['target']}", 11)
        count.size_hint_x = .8
        count.pos_hint = {'x': .08, 'y': .035}
        self.add_widget(count)
        self.bind(on_release=lambda *_: action())


class HomeAction(ButtonBehavior, Surface):
    def __init__(self, title, subtitle, icon, action, light=False):
        super().__init__(fill=INK if light else PANEL, radius=22, spacing=dp(12),
                         padding=[dp(17), dp(10)], size_hint_y=None, height=dp(75))
        colour = CANVAS if light else INK
        self.add_widget(Image(source=str(ASSETS / f'field-{icon}.png'), color=colour,
                              size_hint=(None, None), size=(dp(24), dp(24)),
                              pos_hint={'center_y': .5}))
        copy = BoxLayout(orientation='vertical')
        copy.add_widget(text(title, 18, colour, height=29))
        copy.add_widget(text(subtitle, 12, SOFT if light else MUTED, height=21))
        self.add_widget(copy)
        arrow = Surface(radius=20, fill=CANVAS if light else LIME,
                        size_hint=(None, None), size=(dp(33), dp(33)), pos_hint={'center_y': .5})
        arrow.add_widget(Label(text='›', color=INK if light else CANVAS, font_size=sp(24)))
        self.add_widget(arrow)
        self.bind(on_release=lambda *_: action())


class NavItem(ButtonBehavior, BoxLayout):
    def __init__(self, name, active, action):
        super().__init__(orientation='vertical', padding=dp(2))
        colour = LIME if active else INK
        self.add_widget(Image(source=str(ASSETS / ('field-' + name.lower() + '.png')),
                              color=colour, size_hint=(None, None), size=(dp(20), dp(20)),
                              pos_hint={'center_x': .5}))
        self.add_widget(Label(text=name, color=colour, font_size=sp(11)))
        self.bind(on_release=lambda *_: action())


def text(value, size=14, colour=INK, height=None, bold=False):
    label = Label(text=str(value), color=colour, font_size=sp(size), bold=bold,
                  size_hint_y=None, halign='left', valign='middle')
    label.bind(width=lambda obj, width: setattr(obj, 'text_size', (max(0, width), None)))
    if height:
        label.height = dp(height)
    else:
        label.bind(texture_size=lambda obj, texture: setattr(obj, 'height', texture[1] + dp(8)))
    return label


def field(hint, value='', password=False, multiline=False):
    return TextInput(text=value, hint_text=hint, password=password, multiline=multiline,
                     size_hint_y=None, height=dp(120 if multiline else 48), font_size=sp(14),
                     padding=[dp(15), dp(14)], background_normal='', background_active='',
                     hint_text_color=MUTED, background_color=PANEL, foreground_color=INK, cursor_color=INK,
                     write_tab=False)


class SecretField(Surface):
    """Masked on creation and submission. The switch only affects this entry."""
    def __init__(self, hint):
        super().__init__(size_hint_y=None, height=dp(52), radius=20, padding=[dp(3), dp(2), dp(5), dp(2)])
        self.entry = field(hint, password=True)
        self.entry.background_color = (0, 0, 0, 0)
        self.add_widget(self.entry)
        self.switch = Pill('Show', self.toggle, fill=PANEL, colour=LIME, size_hint_x=None, width=dp(54))
        self.add_widget(self.switch)

    def toggle(self):
        self.entry.password = not self.entry.password
        self.switch.caption.text = 'Show' if self.entry.password else 'Hide'

    def conceal(self):
        self.entry.password = True
        self.switch.caption.text = 'Show'


class SferaApp(App):
    title = 'Sfera'
    icon = str(ROOT / 'appdata/icon.png')

    def build(self):
        if platform not in ('android', 'ios'):
            Window.size = (420, 840)
        Window.clearcolor = CANVAS
        Window.softinput_mode = 'below_target'
        Window.bind(on_keyboard=self.back_key)
        self.vault = None
        self.current_id = None
        self.tab = 'Home'
        self.form_filter = 'all'
        self.syncing = False
        self.pending_acks = []
        self.auth_pending = False
        self.account_ready = False
        self.ios_cipher = None
        self.unlock_generation = 0
        self.backgrounded = False
        self.dialog = None
        self.data_dir = Path(os.environ.get('SFERA_DATA_DIR', self.user_data_dir))
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.data_dir / 'vault.sqlite3'
        self.pin_db = self.data_dir / 'pin-vault.sqlite3'
        self.enrollment = None
        self.root_frame = FloatLayout()
        self.root_frame.add_widget(Image(source=str(ASSETS / 'field-glow.png'), fit_mode='fill'))
        self.outer = BoxLayout(orientation='vertical', padding=[dp(18), dp(12), dp(18), 0])
        self.header = BoxLayout(size_hint_y=None, height=dp(56), spacing=dp(10))
        self.scroll = ScrollView(do_scroll_x=False, bar_width=0)
        self.content = BoxLayout(orientation='vertical', size_hint_y=None, spacing=dp(12),
                                 padding=[0, dp(8), 0, dp(110)])
        self.content.bind(minimum_height=self.content.setter('height'))
        self.scroll.add_widget(self.content)
        self.outer.add_widget(self.header)
        self.outer.add_widget(self.scroll)
        self.root_frame.add_widget(self.outer)
        self.nav = None
        self.lock_screen()
        Clock.schedule_interval(self.expire_session, 5)
        return self.root_frame

    def on_start(self):
        if platform == 'android':
            from android import activity
            from android.runnable import run_on_ui_thread
            from jnius import autoclass
            activity.bind(on_activity_result=self.auth_result)

            @run_on_ui_thread
            def protect_window():
                current = autoclass('org.kivy.android.PythonActivity').mActivity
                current.getWindow().addFlags(8192)  # FLAG_SECURE
            protect_window()

    def reset_page(self, form=False):
        self.content.padding = [0, dp(8), 0, dp(110)]
        self.header.height = dp(56)
        self.content.clear_widgets()
        self.header.clear_widgets()
        self.scroll.scroll_y = 1
        if self.nav:
            self.root_frame.remove_widget(self.nav)
            self.nav = None
        if form:
            self.header.add_widget(Pill('<', self.previous, fill=SOFT, size_hint_x=.18, height=36))
            self.header.add_widget(text('New response', 13))
            self.header.add_widget(Pill('Save & exit', self.exit_form, fill=SOFT, height=36))
        else:
            self.header.add_widget(text('sfera.', 26, bold=True))
            if not self.vault:
                self.header.add_widget(text('FIELD RESEARCH', 9, MUTED))
        if self.vault and self.account_ready and not form:
            if self.tab != 'Home':
                self.header.add_widget(Pill('Lock', self.lock_screen, fill=SOFT, size_hint_x=.45, height=36))
            self.nav = Surface(fill=PANEL, radius=32, size_hint=(.92, None), height=dp(62),
                               pos_hint={'center_x': .5, 'y': .018}, padding=dp(6), spacing=dp(4))
            for name in ('Home', 'Forms', 'Sync', 'Profile'):
                self.nav.add_widget(NavItem(name, self.tab == name, lambda n=name: self.go(n)))
            self.root_frame.add_widget(self.nav)

    def add(self, widget):
        self.content.add_widget(widget)
        return widget

    def heading(self, title, subtitle=''):
        self.add(text(title, 31))
        if subtitle:
            self.add(text(subtitle, 13, MUTED))

    def notice(self, title, message):
        if self.dialog:
            self.dialog.dismiss()
        modal = ModalView(size_hint=(.9, None), height=dp(300), background_color=(0, 0, 0, 0))
        card = Surface(orientation='vertical', padding=dp(22), spacing=dp(12), radius=28)
        card.add_widget(text(title, 24))
        card.add_widget(text(message, 14, MUTED))
        card.add_widget(Pill('Got it', modal.dismiss))
        modal.add_widget(card)
        self.dialog = modal
        modal.open()

    def lock_screen(self, *_):
        self.unlock_generation += 1
        self.account_ready = False
        if self.dialog:
            self.dialog.dismiss()
            self.dialog = None
        if self.vault:
            self.vault.close()
        self.vault = None
        if self.ios_cipher is not None:
            self.ios_cipher.close()
            self.ios_cipher = None
        self.current_id = None
        self.enrollment = None
        self.tab = 'Home'
        self.reset_page()
        self.heading('Study catalogue', 'Browse studies. Sign in to start an interview.')
        self.add(Pill('Unlock with PIN' if self.pin_db.exists() else 'Sign in or create account', self.request_access))
        for study in STUDIES:
            card = Surface(orientation='vertical', size_hint_y=None, height=dp(168), padding=dp(16))
            card.add_widget(text(study['title'], 23))
            card.add_widget(text(study['description'], 14, MUTED))
            card.add_widget(Pill('Start interview', self.request_access, height=40))
            self.add(card)

    def request_access(self):
        if not self.pin_db.exists():
            self.welcome_screen()
            return
        try:
            self.vault = Vault(self.pin_db, device_cipher(platform, self.data_dir, False))
            self.unlocked_at = time.monotonic()
            state = self.vault.account()['pin']
            if state['failures'] >= 10:
                self.account_screen('login', recovery=True)
            else:
                self.pin_screen()
        except Exception:
            if self.vault:
                self.vault.close()
                self.vault = None
            self.reset_page()
            self.heading('Local key unavailable', 'Unlock your OS key store and try again.')
            self.add(Pill('Retry', self.request_access))

    def migrate_screen(self):
        self.reset_page()
        self.heading('Import existing interviews', 'Unlock your previous Sfera vault once to keep its data.')
        self.unlock_error = self.add(text('', 13, MUTED, height=44))
        if platform == 'ios':
            self.add(Pill('Unlock previous vault', self.ios_unlock))
        elif platform == 'android':
            self.add(Pill('Unlock previous vault', self.android_unlock))
        else:
            password = self.add(SecretField('Previous vault passphrase'))
            def unlock():
                value = password.entry.text
                password.entry.text = ''
                self.open_vault(value)
            self.add(Pill('Import interviews', unlock))

    def ios_unlock(self):
        if self.auth_pending:
            return

        self.auth_pending = True
        generation = self.unlock_generation
        existing = self.db_path.exists()
        self.unlock_error.text = 'Waiting for device authentication…'

        def worker():
            cipher = None
            print('[SferaUI] Worker started', flush=True)

            try:
                from .ios_crypto import IOSCipher
                cipher = IOSCipher(existing)
                print('[SferaUI] Swift returned successfully', flush=True)
            except Exception as exc:
                print(
                    '[SferaUI] Bridge failed:',
                    type(exc).__name__,
                    flush=True
                )

            def done(_):
                print(
                    '[SferaUI] UI callback:',
                    'backgrounded=', self.backgrounded,
                    'generation_changed=',
                    generation != self.unlock_generation,
                    flush=True
                )
                self.auth_pending = False

                if generation != self.unlock_generation:
                    if cipher is not None:
                        cipher.close()
                    return

                try:
                    from pyobjus import autoclass
                    application = autoclass(
                        'UIApplication'
                    ).sharedApplication()
                    native_state = application.applicationState
                    state = int(
                        native_state() if callable(native_state)
                        else native_state
                    )
                    self.backgrounded = state != 0
                    print('[SferaUI] Native app state:', state, flush=True)
                except Exception as exc:
                    self.backgrounded = True
                    print(
                        '[SferaUI] State check failed:',
                        repr(exc),
                        flush=True
                    )
                
                
                
                if self.backgrounded:
                    if cipher is not None:
                        cipher.close()
                    self.unlock_error.text = (
                        'App was inactive. Return to Sfera and retry.'
                    )
                    return

                if cipher is None:
                    self.unlock_error.text = (
                        'Unlock failed or cancelled. Please retry.'
                    )
                    return

                print('[SferaUI] Opening vault', flush=True)
                self.ios_cipher = cipher
                self.open_vault()
                print(
                    '[SferaUI] Vault open:',
                    self.vault is not None,
                    flush=True
                )

            print('[SferaUI] Scheduling UI callback', flush=True)
            Clock.schedule_once(done, 0.3)

        threading.Thread(target=worker, daemon=True).start()

    def android_unlock(self):
        if self.auth_pending:
            return
        self.android_generation = self.unlock_generation
        try:
            from android.runnable import run_on_ui_thread
            from jnius import autoclass, cast
            activity = autoclass('org.kivy.android.PythonActivity').mActivity
            manager = cast('android.app.KeyguardManager', activity.getSystemService('keyguard'))
            if not manager.isDeviceSecure():
                self.notice('Device lock required', 'Set an Android screen-lock PIN or password, then reopen Sfera.')
                return
            # Create the auth-bound key BEFORE the credential confirmation.
            self.android_cipher = AndroidCipher(self.db_path.exists())
            intent = manager.createConfirmDeviceCredentialIntent('Unlock Sfera', 'Open your encrypted research vault')
            if intent is None:
                raise ValueError('Device credential confirmation is unavailable.')
            self.auth_pending = True

            @run_on_ui_thread
            def launch():
                activity.startActivityForResult(intent, 7412)
            launch()
        except Exception:
            self.auth_pending = False
            self.unlock_error.text = 'Android key access failed. Check the device lock. Existing data was not reset.'

    def auth_result(self, request, result, intent):
        if request != 7412 or not self.auth_pending:
            return

        def complete(_):
            self.auth_pending = False
            if result == -1 and not self.backgrounded and self.android_generation == self.unlock_generation:
                self.open_vault()
            else:
                self.unlock_error.text = 'Unlock cancelled.'
        Clock.schedule_once(complete, .25)

    def open_vault(self, password=''):
        try:
            if platform == 'android':
                cipher = self.android_cipher
            elif platform == 'ios':
                cipher = self.ios_cipher
                if cipher is None:
                    raise ValueError('iOS device authentication is required.')
            else:
                cipher = desktop_cipher(self.data_dir, password)
            self.vault = Vault(self.db_path, cipher)
            self.unlocked_at = time.monotonic()
            owner = self.vault.account().get('profile')
            incoming, settings = self.enrollment
            if owner and (owner['id'] != incoming['id'] or self.vault.settings()['url'] != settings['url']):
                self.vault.close()
                self.vault = None
                self.enrollment = None
                self.account_screen()
                self.notice('Account mismatch', 'Sign in with the owner of the existing interviews.')
                return
            self.pin_screen(setup=True)
        except Exception:
            if self.vault:
                self.vault.close()
            self.vault = None
            if self.ios_cipher is not None:
                self.ios_cipher.close()
                self.ios_cipher = None
            self.unlock_error.text = 'Could not unlock. Check credentials; damaged or missing keys are not replaced.'

    def expire_session(self, _):
        if self.vault and time.monotonic() - self.unlocked_at >= 240:
            self.lock_screen()

    def on_pause(self):
        self.backgrounded = True
        for widget in self.content.children:
            if isinstance(widget, SecretField):
                widget.conceal()
        if self.vault or (self.enrollment and not self.auth_pending):
            self.lock_screen()
        return True

    def on_resume(self):
        self.backgrounded = False

    def on_stop(self):
        self.unlock_generation += 1
        if self.vault:
            self.vault.close()
            self.vault = None
        if self.ios_cipher is not None:
            self.ios_cipher.close()
            self.ios_cipher = None

    def safe(self, action):
        try:
            return action()
        except Exception:
            self.lock_screen()
            self.notice('Vault access stopped', 'Unlock again. If the problem persists, do not modify or delete the database; a record or key may be damaged.')
            return None

    def go(self, tab):
        if not self.account_ready or not self.vault:
            return
        self.tab, self.current_id = tab, None
        self.reset_page()
        self.safe({'Home': self.home, 'Forms': self.forms, 'Sync': self.sync_page, 'Profile': self.profile}[tab])

    def home(self):
        records = self.vault.all()
        self.add(text('My fieldwork', 44, height=78))
        quick = BoxLayout(size_hint_y=None, height=dp(38), spacing=dp(8))
        for label, status in [('All', None), ('Drafts', 'draft'), ('Ready', 'ready')]:
            chip = Pill(label, lambda s=status: self.filter_forms(s), fill=PANEL, height=36,
                        size_hint_x=None, width=dp(60 if status is None else 72))
            if status is None:
                with chip.canvas.after:
                    Color(*LIME)
                    outline = Line(width=dp(.8))
                def position_outline(widget, *_):
                    outline.rounded_rectangle = (*widget.pos, *widget.size, dp(18))
                chip.bind(pos=position_outline, size=position_outline)
                position_outline(chip)
            quick.add_widget(chip)
        self.add(quick)
        self.add(Widget(size_hint_y=None, height=dp(5)))
        cards = GridLayout(cols=2, spacing=dp(10), row_default_height=min(dp(254), max(dp(182), Window.height * .30)),
                           row_force_default=True, size_hint_y=None)
        cards.bind(minimum_height=cards.setter('height'))
        for study in STUDIES:
            completed = sum(r['study'] == study['id'] and r['status'] != 'draft' for r in records)
            cards.add_widget(StudyCard(study, completed, lambda key=study['id']: self.start_response(key)))
        self.add(cards)
        draft = next((r for r in records if r['status'] == 'draft'), None)
        if draft:
            self.add(HomeAction('Continue interview', study_for(draft)['title'] + '  ·  Draft',
                                'forms', lambda: self.show_record(draft['id'])))
        ready = sum(r['status'] == 'ready' for r in records)
        subtitle = f"{ready} interview" if ready == 1 else f"{ready} interviews"
        self.add(HomeAction('Ready to sync', subtitle, 'sync', lambda: self.go('Sync'), light=True))

    def filter_forms(self, status):
        if status:
            self.form_filter = status
            self.go('Forms')
        else:
            self.go('Home')

    def forms(self):
        self.heading('My responses', 'From first draft to final response.')
        filters = BoxLayout(size_hint_y=None, height=dp(38), spacing=dp(5))
        for title, status in [('All', 'all'), ('Drafts', 'draft'), ('Ready', 'ready'), ('Synced', 'sent')]:
            filters.add_widget(Pill(title, lambda s=status: self.filter_forms(s), height=38,
                                   fill=LIME if status == self.form_filter else SOFT))
        self.add(filters)
        records = [r for r in self.vault.all() if self.form_filter == 'all' or r['status'] == self.form_filter]
        if not records:
            self.add(text('No responses here yet. Start an interview from Home.', 15, MUTED))
        for record in records:
            card = Surface(orientation='vertical', padding=dp(16), spacing=dp(5),
                           size_hint_y=None, height=dp(155))
            card.add_widget(text(study_for(record)['title'], 17, height=25))
            status = {'draft': 'Draft', 'ready': 'Ready to sync', 'sent': 'Synced'}[record['status']]
            card.add_widget(text(f"{record['id'][:8]}   •   {status}", 12, MUTED, height=22))
            card.add_widget(text(record['updated'].replace('T', ' ')[:16] + ' UTC', 10, MUTED, height=18))
            card.add_widget(Pill('Continue' if record['status'] == 'draft' else 'View response',
                                  lambda identifier=record['id']: self.show_record(identifier), height=40))
            self.add(card)

    def start_response(self, study):
        if not self.account_ready or self.vault is None:
            self.request_access()
            return
        def action():
            record = new_response(study)
            self.vault.save_draft(record)
            self.current_id = record['id']
            self.show_form()
        self.safe(action)

    def show_record(self, identifier):
        def action():
            self.current_id = identifier
            record = self.vault.get(identifier)
            if record['status'] == 'draft':
                self.show_form()
            else:
                self.reset_page()
                self.heading('Response details', identifier[:8])
                self.render_answers(record)
                self.add(Pill('Back to responses', lambda: self.go('Forms')))
        self.safe(action)

    def show_form(self):
        record = self.vault.get(self.current_id)
        study = study_for(record)
        step = record['step']
        self.reset_page(form=True)
        self.add(Artwork(study_art(study, wide=True), size_hint_y=None, height=dp(146)))
        self.add(text(f"{record['id'][:8]}   /   {study['title']} · v{study['version']}", 11, MUTED))
        if step == 0:
            self.heading('Before you begin', 'Read this introduction to the participant.')
            self.add(text(f"Taking part is voluntary. We do not ask for names or contact details. This interview takes {study['minutes']} minutes. You can stop at any time.", 15, MUTED))
            checked = record['answers'].get('consent', False)
            self.add(Pill(('Selected: ' if checked else '') + 'Participant agrees',
                          lambda: self.choose('consent', not checked), fill=LIME if checked else PANEL, height=58))
        elif step <= len(study['questions']):
            question = study['questions'][step - 1]
            self.add(text(f"QUESTION {step} OF {len(study['questions'])}", 11, MUTED))
            track = Surface(fill=SOFT, radius=3, size_hint_y=None, height=dp(5))
            track.add_widget(Surface(fill=LIME, radius=3, size_hint_x=step))
            if step < len(study['questions']):
                track.add_widget(Widget(size_hint_x=len(study['questions']) - step))
            self.add(track)
            self.heading(question['title'], question.get('description', ''))
            answer = record['answers'].get(question['id'])
            if question['type'] in ('radio', 'multi'):
                for option in question['options']:
                    selected = option in (answer or []) if question['type'] == 'multi' else answer == option
                    self.add(Pill(('•  ' if selected else '') + option,
                                  lambda o=option, q=question: self.select_option(q, o),
                                  fill=LIME if selected else PANEL, height=52))
            elif question['type'] == 'scale':
                row = BoxLayout(size_hint_y=None, height=dp(60), spacing=dp(8))
                for value in range(1, 6):
                    row.add_widget(Pill(str(value), lambda v=value, k=question['id']: self.choose(k, v),
                                        fill=LIME if answer == value else PANEL, height=60))
                self.add(row)
                self.add(text(question['low'] + '  —  ' + question['high'], 11, MUTED))
            else:
                entry = field('Participant comments…', answer or '', multiline=True)
                self.add(entry)
                entry.bind(text=lambda obj, value, key=question['id']: self.save_text(key, value))
                self.add(text('Optional • up to 800 characters', 11, MUTED))
        else:
            self.heading('Everything look right?', 'Review the answers before finishing.')
            self.render_answers(record)
        self.add(Pill('Finish response' if step > len(study['questions']) else 'Next question  ›', self.next_question))
        self.add(text('Draft saved locally • encrypted vault', 11, MUTED))

    def render_answers(self, record):
        for question in study_for(record)['questions']:
            value = record['answers'].get(question['id'], '')
            self.add(text(question['title'], 12, MUTED))
            self.add(text(', '.join(value) if isinstance(value, list) else str(value or 'No answer'), 15))

    def choose(self, key, value):
        def action():
            record = self.vault.get(self.current_id)
            record['answers'][key] = value
            self.vault.save_draft(record)
            self.show_form()
        self.safe(action)

    def select_option(self, question, option):
        if question['type'] == 'radio':
            self.choose(question['id'], option)
            return
        def action():
            values = self.vault.get(self.current_id)['answers'].get(question['id'], [])
            if option in values:
                values.remove(option)
            else:
                values.append(option)
                if option == 'None of these':
                    values = ['None of these']
                else:
                    values = [v for v in values if v != 'None of these']
            self.choose(question['id'], values)
        self.safe(action)

    def save_text(self, key, value):
        if self.vault and self.current_id:
            def action():
                record = self.vault.get(self.current_id)
                record['answers'][key] = value
                self.vault.save_draft(record)
            self.safe(action)

    def next_question(self):
        def action():
            record = self.vault.get(self.current_id)
            questions = study_for(record)['questions']
            step = record['step']
            try:
                if step == 0 and record['answers'].get('consent') is not True:
                    raise ValueError('Please obtain participant consent first.')
                if 1 <= step <= len(questions):
                    question = questions[step - 1]
                    validate_answer(question, record['answers'].get(question['id'], '' if question['type'] == 'text' else None))
            except ValueError as exc:
                self.notice('One more thing', str(exc))
                return
            if step > len(questions):
                self.vault.finish(record['id'])
                self.form_filter = 'ready'
                self.go('Forms')
                self.notice('Response saved', 'It is encrypted on this device and ready to sync when the server is available.')
            else:
                record['step'] += 1
                self.vault.save_draft(record)
                self.show_form()
        self.safe(action)

    def previous(self):
        def action():
            record = self.vault.get(self.current_id)
            if record['step']:
                record['step'] -= 1
                self.vault.save_draft(record)
                self.show_form()
            else:
                self.exit_form()
        self.safe(action)

    def exit_form(self):
        self.form_filter = 'draft'
        self.go('Forms')

    def sync_page(self):
        records = self.vault.queue()
        settings = self.vault.settings()
        self.heading('Sync', 'Bring your fieldwork together.')
        card = Surface(orientation='vertical', padding=dp(20), spacing=dp(12), size_hint_y=None, height=dp(220))
        card.add_widget(text(f'{len(records)} responses ready', 25))
        card.add_widget(text('Sync in progress…' if self.syncing else ('Connect to the configured server when you have internet.' if settings.get('url') else 'Add your research server in Profile. No responses are sent until you configure it.'), 13, MUTED))
        button = Pill('Syncing…' if self.syncing else 'Sync responses', self.begin_sync)
        button.disabled = self.syncing or not records or not settings.get('url') or not settings.get('token')
        card.add_widget(button)
        self.add(card)
        self.add(Pill('Server settings', self.server_settings, fill=SOFT))
        for record in records:
            self.add(text(f"{record['id'][:8]}   •   {study_for(record)['title']}", 14))
        self.add(text('If a connection fails, responses stay in the queue. Retrying does not create a second copy on the reference server.', 12, MUTED))

    def begin_sync(self):
        if self.syncing or not self.vault:
            return
        def prepare():
            # Refuse to sync a broken local chain: the break must be investigated first.
            self.vault.verify_chain()
            return self.vault.settings(), self.vault.queue()
        prepared = self.safe(prepare)
        if not prepared:
            return
        settings, records = prepared
        self.syncing = True
        self.go('Sync')
        def worker():
            accepted, failure = [], False
            for record in records:
                try:
                    accepted.append(send_response(settings['url'], settings['token'], record))
                except Exception:
                    failure = True
                    break
            def done(_, attempts=0):
                self.syncing = False
                self.pending_acks.extend(accepted)
                if self.vault and self.account_ready:
                    def commit():
                        for identifier in self.pending_acks:
                            self.vault.mark_sent(identifier)
                        self.pending_acks.clear()
                        if self.tab == 'Sync' and not self.current_id:
                            self.go('Sync')
                        self.notice('Sync paused' if failure else 'Sync complete',
                                    f'{len(accepted)} responses confirmed by the server.' +
                                    (' Check internet, HTTPS certificate and server credentials. Other responses remain queued.' if failure else ''))
                    self.safe(commit)
            Clock.schedule_once(done)
        threading.Thread(target=worker, daemon=True).start()

    def entry_layout(self):
        self.reset_page()
        self.header.clear_widgets()
        self.header.height = 0
        self.content.padding = [dp(8), dp(12), dp(8), dp(24)]

    def entry_mark(self):
        self.add(Image(source=str(ASSETS / 'field-mark.png'), size_hint=(None, None),
                       size=(dp(58), dp(58))))

    def welcome_screen(self):
        self.entry_layout()
        # Anchor the actions to the lower edge as the viewport changes.
        panel = BoxLayout(orientation='vertical', size_hint_y=None, spacing=dp(14))
        self.scroll.bind(height=panel.setter('height'))
        panel.height = self.scroll.height
        panel.add_widget(Widget(size_hint_y=1))
        panel.add_widget(Image(source=str(ASSETS / 'field-mark.png'), size_hint=(None, None),
                               size=(dp(66), dp(66))))
        panel.add_widget(text('Your fieldwork.\nYour space.', 47))
        panel.add_widget(Widget(size_hint_y=.28))
        panel.add_widget(Pill('Browse studies', self.lock_screen, fill=SOFT))
        actions = BoxLayout(size_hint_y=None, height=dp(54), spacing=dp(10))
        actions.add_widget(Pill('Create account', lambda: self.account_screen('register'),
                                fill=SOFT, height=54))
        actions.add_widget(Pill('Sign in', self.account_screen, height=54))
        panel.add_widget(actions)
        panel.padding = [0, 0, 0, dp(42)]
        self.add(panel)

    def account_field(self, hint, value):
        row = self.add(Surface(radius=20, size_hint_y=None, height=dp(52), padding=dp(2)))
        entry = field(hint, value)
        entry.background_color = (0, 0, 0, 0)
        row.add_widget(entry)
        return entry

    def entry_message(self):
        label = self.add(text('', 13, MUTED, height=1))
        label.bind(texture_size=lambda w, size: setattr(w, 'height', size[1] if w.text else 0))
        return label

    def account_screen(self, mode='login', recovery=False):
        self.entry_layout()
        if not self.vault:
            self.add(Pill('‹  Back', self.welcome_screen, fill=PANEL, size_hint_x=None, width=dp(76), height=38))
        self.add(Widget(size_hint_y=None, height=min(dp(92), Window.height * .09)))
        self.entry_mark()
        vault = self.vault
        settings = vault.settings() if vault else {}
        local = vault.account().get('profile', {}) if vault else {}
        edit = mode == 'edit'
        self.heading({'login': 'Sign in', 'register': 'Create account', 'edit': 'Edit profile'}[mode])
        username = self.account_field('Username', local.get('username', ''))
        nickname = self.account_field('Display name', local.get('nickname', '')) if mode != 'login' else None
        if mode == 'register':
            self.add(text(PASSWORD_HINT, 13, MUTED))
        password = self.add(SecretField('Account password'))
        confirm = self.add(SecretField('Repeat account password')) if mode == 'register' else None
        message = self.entry_message()
        def submit():
            secret = password.entry.text
            password.conceal()
            if confirm:
                confirm.conceal()
                if not valid_new_password(secret):
                    message.text = PASSWORD_HINT
                    return
                if secret != confirm.entry.text:
                    message.text = 'The passwords do not match.'
                    return
            try:
                import json
                endpoint = settings.get('url') or os.environ.get('SFERA_SERVER_URL')
                if not endpoint:
                    endpoint = json.loads((ASSETS / 'server.json').read_text())['url']
                if not endpoint:
                    raise ValueError('The account service has not been configured for this build.')
                base = validate_url(endpoint)
                credential = settings.get('token', '') if edit else ''
            except ValueError as exc:
                message.text = str(exc)
                return
            fields = dict(username=username.text.strip(), password=secret)
            if nickname:
                fields['nickname'] = nickname.text.strip()
            button.disabled = True
            password.entry.text = ''
            if confirm:
                confirm.entry.text = ''
            message.text = 'Connecting…'
            def worker():
                try:
                    result = account_request(base, credential, mode, fields)
                    error = ''
                except ValueError as exc:
                    result, error = None, str(exc)
                except Exception:
                    result, error = None, 'Could not connect. Check the HTTPS address and connection.'
                def done(_):
                    if self.vault is not vault or message.parent is None:
                        return
                    button.disabled = False
                    if self.backgrounded:
                        message.text = 'Return to Sfera and try again.'
                        return
                    if error:
                        message.text = error
                        return
                    connection = dict(url=base, token=result.pop('device_token', credential))
                    if vault is None:
                        self.enrollment = result, connection
                        if self.db_path.exists():
                            self.migrate_screen()
                        else:
                            self.pin_screen(setup=True)
                        return
                    try:
                        vault.bind_account(result, connection)
                    except ValueError as exc:
                        message.text = str(exc)
                        return
                    if recovery:
                        self.pin_screen(setup=True)
                    else:
                        self.account_ready = True
                        self.go('Profile' if edit else 'Home')
                Clock.schedule_once(done)
            threading.Thread(target=worker, daemon=True).start()
        button = self.add(Pill('Save profile' if edit else ('Create account' if confirm else 'Sign in'), submit))
        if not local:
            other = 'register' if mode == 'login' else 'login'
            self.add(Pill('Create account' if other == 'register' else 'Already registered? Sign in',
                          lambda: self.account_screen(other), fill=SOFT))
        elif edit:
            self.add(Pill('Cancel', lambda: self.go('Profile'), fill=SOFT))

    def pin_screen(self, setup=False):
        self.entry_layout()
        self.add(Widget(size_hint_y=None, height=min(dp(200), Window.height * .24)))
        self.entry_mark()
        self.heading('Create your Sfera PIN' if setup else 'Unlock with Sfera PIN')
        self.add(Pill('Back to catalogue', self.lock_screen, fill=SOFT))
        pin = self.add(SecretField('6–12 digits'))
        pin.entry.input_filter = 'int'
        repeat = self.add(SecretField('Repeat PIN')) if setup else None
        message = self.entry_message()
        def submit():
            value = pin.entry.text
            pin.conceal()
            pin.entry.text = ''
            if setup:
                repeat.conceal()
                matches = value == repeat.entry.text
                repeat.entry.text = ''
                if not matches:
                    message.text = 'The PINs do not match.'
                    return
                try:
                    if self.enrollment:
                        from .storage import enroll_vault
                        profile, settings = self.enrollment
                        new_vault = enroll_vault(self.pin_db, device_cipher(platform, self.data_dir, True),
                                                 profile, settings, value, self.vault)
                        if self.vault:
                            self.vault.close()
                        self.vault = new_vault
                        self.enrollment = None
                    else:
                        self.vault.set_pin(value)
                except ValueError as exc:
                    message.text = str(exc)
                    return
            elif not self.vault.verify_pin(value):
                if self.vault.account()['pin']['failures'] >= 10:
                    self.account_screen('login', recovery=True)
                else:
                    message.text = 'Incorrect PIN.'
                return
            self.account_ready = True
            self.unlocked_at = time.monotonic()
            for identifier in self.pending_acks:
                self.vault.mark_sent(identifier)
            self.pending_acks.clear()
            self.go('Home')
        self.add(Pill('Save PIN' if setup else 'Unlock', lambda: self.safe(submit)))
        if not setup:
            self.add(Pill('Reset using account password', lambda: self.account_screen('login', recovery=True), fill=SOFT))

    def profile(self):
        local = self.vault.account()['profile']
        self.heading(local['nickname'], '@' + local['username'])
        self.add(Pill('Edit profile', lambda: self.account_screen('edit')))
        self.add(Pill('Refresh from server', self.refresh_profile, fill=SOFT))
        self.add(Pill('Reconnect device', lambda: self.account_screen('login'), fill=SOFT))
        for title, description in [
            ('Local vault', 'Answers and API credentials are encrypted before writing to SQLite.'),
            ('Device access', 'Your Sfera PIN unlocks the app. The operating system stores the vault key.'),
            ('Session lock', 'Locks when backgrounded and after four minutes. Unlock to continue.')]:
            card = Surface(orientation='vertical', padding=dp(18), spacing=dp(6), size_hint_y=None, height=dp(118))
            card.add_widget(text(title, 18))
            card.add_widget(text(description, 12, MUTED))
            self.add(card)
        self.add(Pill('Research server', self.server_settings))
        self.add(Pill('Lock app', self.lock_screen, fill=SOFT))
        self.add(text('Sfera 0.4 • Development version\nMobile key handling requires testing on real devices. Pilot templates are included; study administration is not yet implemented.', 12, MUTED))

    def server_settings(self):
        settings = self.vault.settings()
        self.notice('Research server', settings['url'])

    def refresh_profile(self):
        vault = self.vault
        settings = vault.settings()
        def worker():
            try:
                profile = account_request(settings['url'], settings['token'], 'profile', {})
            except Exception:
                profile = None
            def done(_):
                if self.vault is not vault or not self.account_ready or self.tab != 'Profile':
                    return
                if profile is None:
                    self.notice('Offline profile', 'Could not refresh. Your last saved profile is available.')
                else:
                    vault.bind_account(profile, settings)
                    self.go('Profile')
            Clock.schedule_once(done)
        threading.Thread(target=worker, daemon=True).start()

    def back_key(self, window, key, *args):
        if key != 27 or not self.vault:
            return False
        if self.dialog and self.dialog.parent:
            self.dialog.dismiss()
        elif self.current_id:
            self.go('Forms')
        elif self.tab != 'Home':
            self.go('Home')
        else:
            self.lock_screen()
        return True
