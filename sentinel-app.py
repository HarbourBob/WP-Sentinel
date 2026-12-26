#!/usr/bin/env python3
"""A window for running sentinel-remote.py scans without typing commands.

It fills in the same options you would type, runs sentinel-remote.py, shows its output and
opens the pages it makes. Everything still happens over SSH from this computer, and evidence
stays here. See documentation/APP.txt.
"""
import argparse
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import queue
import re
import subprocess
import sys
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog, ttk
import webbrowser

HERE = Path(__file__).resolve().parent
WINDOWS_GUIDE = HERE.parent / 'Windows User Guide.pdf'
REMOTE = HERE / 'sentinel-remote.py'
SETTINGS = Path.home() / '.wp-sentinel-app.json'
DEFAULT_EVIDENCE = (Path.home() if Path(sys.base_prefix) == HERE / 'runtime' else HERE) / 'sentinel-evidence'
USER = re.compile(r'[A-Za-z0-9_][A-Za-z0-9._-]{0,63}')
SERVER = re.compile(r'[A-Za-z0-9][A-Za-z0-9.-]{0,252}')
CONTROL_TEXT = re.compile('[\x00-\x08\x0b-\x1f\x7f]')
OPTIONS = (('core', 'Compare WordPress core files with official copies', '--core'),
           ('plugins', 'Compare plugins with official copies', '--plugins'),
           ('themes', 'Compare themes with official copies', '--themes'),
           ('persistence', 'Check startup files', '--persistence'),
           ('database', 'Check the database (reads its details from wp-config.php)', '--db-from-wp-config'))
# No console windows flash up for the programs run in the background.
QUIET = subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0

spec = importlib.util.spec_from_file_location('sentinel_app_remote', REMOTE)
remote = importlib.util.module_from_spec(spec)
spec.loader.exec_module(remote)
# The scanner's plain-English descriptions of findings, for the Reviews window.
sentinel = remote.load_module('sentinel')
desktop = remote.load_module('desktop_tools')

def console_python():
    """python.exe rather than pythonw.exe, so a console window can show prompts."""
    path = Path(sys.executable)
    return str(path.with_name('python.exe')) if path.name.lower() == 'pythonw.exe' else str(path)

def worker_command(action):
    return [console_python(), '-B', '-u', '-X', 'utf8', str(REMOTE), action]

# Runs one command in its own console window and keeps the window open, so its prompts can be answered.
CONSOLE_STEP = "import subprocess,sys;print(sys.argv[1]+'\\n');r=subprocess.call(sys.argv[2:]);print('\\nFinished.' if r==0 else '\\nDid not finish (exit '+str(r)+').');input('Press Enter to close this window.')"

class ScanProgress(ttk.Frame):
    # Approximate shares of work, rescaled for the checks selected at launch.
    stages = (
        ('connect', 3, 'Connecting to the hosting account'),
        ('prepare', 5, 'Preparing the scanner'),
        ('files', 30, 'Inspecting website files'),
        ('core', 8, 'Checking WordPress core files'),
        ('database', 12, 'Inspecting the database'),
        ('plugins', 16, 'Comparing plugins with WordPress.org'),
        ('themes', 7, 'Comparing themes with WordPress.org'),
        ('startup', 3, 'Checking startup files'),
        ('report', 4, 'Generating the scan report'),
        ('transfer', 5, 'Copying evidence to this computer'),
        ('timeline', 3, 'Building the timeline and comparing scans'),
        ('vulnerabilities', 2, 'Checking for known vulnerabilities'),
        ('seal', 2, 'Sealing evidence and preparing the final report'),
    )

    def __init__(self, parent):
        super().__init__(parent, padding=(0, 3, 0, 6))
        self.active = False
        self.columnconfigure(0, weight=1)
        self.activity = ttk.Label(self, font=('Segoe UI', 10, 'bold'))
        self.activity.grid(row=0, column=0, sticky='w')
        self.percent = ttk.Label(self, font=('Segoe UI', 10, 'bold'))
        self.percent.grid(row=0, column=1, sticky='e')
        self.bar = tk.Canvas(self, height=9, width=1, highlightthickness=0, background='#dce4ec')
        self.bar.grid(row=1, columnspan=2, sticky='ew', pady=4)
        self.fill = self.bar.create_rectangle(0, 0, 0, 9, width=0)
        self.pulse = self.bar.create_rectangle(0, 0, 0, 9, width=0, fill='#78b5ee')
        self.bar.bind('<Configure>', lambda event: self.draw())
        self.stats = ttk.Label(self)
        self.stats.grid(row=2, column=0, sticky='w')
        self.elapsed = ttk.Label(self)
        self.elapsed.grid(row=2, column=1, sticky='e')

    def begin(self, argv):
        flags = {'core': '--core', 'plugins': '--plugins', 'themes': '--themes',
                 'database': '--db-from-wp-config', 'startup': '--persistence'}
        self.plan = {}
        self.weight = 0
        for stage, size, title in self.stages:
            if stage not in flags or flags[stage] in argv:
                self.plan[stage] = (self.weight, size, title)
                self.weight += size
        self.started = time.monotonic()
        self.active = True
        self.partial = self.cancelled = self.unverified = False
        self.value = self.offset = 0
        self.counts = {}
        self.grid()
        self.consume('WPS-PROGRESS connect 0 0')
        self.tick()

    def consume(self, line):
        match = re.fullmatch(r'WPS-PROGRESS ([a-z]+) ([0-9]{1,9}) ([0-9]{1,9})', line.strip())
        if not match:
            return False
        stage, done, total = match[1], int(match[2]), int(match[3])
        if stage == 'partial':
            self.partial = True
            return True
        if stage == 'unverified':
            self.unverified = True
            return True
        if stage in ('pluginsempty', 'themesempty'):
            stage = stage[:-5]
            self.counts[stage] = '0 of 0'
        if stage not in self.plan or (total and done > total):
            return False
        offset, size, title = self.plan[stage]
        if offset < self.offset:
            return True
        self.offset = offset
        self.stage_end = 100 * (offset + size) / self.weight
        self.unknown = not total
        self.value = max(self.value, min(99, int(100 * (offset + size * (done / total if total else 0)) / self.weight)))
        if stage == 'files':
            self.counts[stage] = f'{done:,}'
        if stage in ('plugins', 'themes') and total:
            self.counts[stage] = f'{done:,} of {total:,}'
        if stage == 'core' and total:
            title += f'   {done:,} of {total:,}'
        self.activity.configure(text=title + '…', foreground='#15548d')
        self.percent.configure(text=f'Estimated {self.value}%')
        self.stats.configure(text='      '.join(label + '  ' + self.counts.get(key, '—')
            for key, label in (('files', 'Files inspected'), ('plugins', 'Plugins checked'), ('themes', 'Themes checked'))
            if key in self.plan))
        self.bar.itemconfigure(self.fill, fill='#1769ad')
        return True

    def tick(self):
        if self.active:
            seconds = int(time.monotonic() - self.started)
            self.elapsed.configure(text=f'Elapsed  {seconds // 3600:02}:{seconds // 60 % 60:02}:{seconds % 60:02}')
            self.draw()

    def draw(self):
        if not hasattr(self, 'value'):
            return
        width = self.bar.winfo_width()
        edge = width * self.value / 100
        self.bar.coords(self.fill, 0, 0, edge, 9)
        if self.active and self.unknown:
            room = min(width - edge, max(55, width * self.stage_end / 100 - edge))
            span = min(60, room / 3)
            phase = abs((time.monotonic() - self.started) % 3 - 1.5) / 1.5
            x = edge + (room - span) * phase
            self.bar.coords(self.pulse, x, 0, x + span, 9)
        else:
            self.bar.coords(self.pulse, 0, 0, 0, 0)

    def finish(self, code):
        self.tick()
        self.active = False
        if self.cancelled or code not in (0, 3):
            label, colour = ('Scan stopped', '#805000') if self.cancelled else ('Scan failed', '#b42318')
            self.percent.configure(text='Incomplete')
        else:
            self.value = 100
            self.percent.configure(text='100%')
            if code == 3 or self.partial:
                label, colour = 'Scan completed with incomplete checks', '#995900'
            elif self.unverified:
                label, colour = 'Scan completed with unverified software', '#147442'
                self.stats.configure(text=self.stats['text'] + '     ·     No public copy for some items (see log)')
            else:
                label, colour = 'Scan completed successfully', '#147442'
        self.activity.configure(text=label, foreground=colour)
        self.bar.itemconfigure(self.fill, fill=colour)
        self.draw()


class App:
    def __init__(self, root):
        self.root = root
        self.process = None
        self.lines = queue.Queue()
        # Where the running command's output goes: this window, or one of the clean-up windows.
        self.view = self
        self.windows = {}
        self.last_page = None
        root.title('WP Sentinel')
        root.minsize(840, 640)
        menu = tk.Menu(root)
        root.configure(menu=menu)
        configs = tk.Menu(menu, tearoff=False)
        menu.add_cascade(label='Configuration', menu=configs)
        configs.add_command(label='Save configuration…', command=self.export_settings)
        configs.add_command(label='Load configuration…', command=self.import_settings)
        scheduling = tk.Menu(menu, tearoff=False)
        menu.add_cascade(label='Schedule', menu=scheduling)
        scheduling.add_command(label='Daily scan…', command=self.schedule)
        menu.add_command(label='Baseline', command=self.baseline)
        menu.add_command(label='About', command=self.about)
        saved = self.load_settings()
        self.v = {name: tk.StringVar(value=saved.get(name, default)) for name, default in (
            ('user', ''), ('server', ''), ('port', '22'), ('key', ''), ('root', ''),
            ('evidence', str(DEFAULT_EVIDENCE)), ('vuln_key', ''))}
        self.o = {name: tk.BooleanVar(value=saved.get('options', {}).get(name, name != 'database')) for name, _, _ in OPTIONS}

        frame = ttk.Frame(root, padding=12)
        frame.pack(fill='both', expand=True)
        frame.columnconfigure(1, weight=1)
        row = 0
        def field(label, name, hint='', browse=None):
            nonlocal row
            ttk.Label(frame, text=label).grid(row=row, column=0, sticky='w', pady=2)
            ttk.Entry(frame, textvariable=self.v[name]).grid(row=row, column=1, sticky='ew', pady=2)
            if browse:
                ttk.Button(frame, text='Browse…', command=browse).grid(row=row, column=2, padx=(6, 0))
            row += 1
            if hint:
                ttk.Label(frame, text=hint, foreground='#666').grid(row=row, column=1, columnspan=2, sticky='w')
                row += 1

        ttk.Label(frame, text='Connection', font=('Segoe UI', 11, 'bold')).grid(row=row, column=0, sticky='w'); row += 1
        field('SSH username', 'user', 'From your host\'s SSH page, such as u1234-abcd')
        field('Server', 'server', 'Such as uk80.siteground.eu')
        field('Port', 'port', 'SSH port, not FTP. SiteGround uses 18765; many hosts use 22')
        field('Private key file', 'key', 'The key file you downloaded or created for SSH', self.pick_key)
        field('Site folder on server', 'root', 'Such as /home/customer/www/example.com/public_html')

        ttk.Label(frame, text='Scan', font=('Segoe UI', 11, 'bold')).grid(row=row, column=0, sticky='w', pady=(10, 0)); row += 1
        for name, label, _ in OPTIONS:
            ttk.Checkbutton(frame, text=label, variable=self.o[name]).grid(row=row, column=0, columnspan=3, sticky='w'); row += 1
        field('Wordfence key file', 'vuln_key', 'Optional: checks versions for known vulnerabilities. See VULNERABILITIES.txt', self.pick_vuln_key)
        field('Evidence folder', 'evidence', 'On this computer. Each scan is saved and sealed here', self.pick_evidence)
        ttk.Button(frame, text='Site code…', command=self.site_code).grid(row=row-1, column=2, padx=(6, 0))

        buttons = ttk.Frame(frame)
        buttons.grid(row=row, column=0, columnspan=3, sticky='w', pady=(10, 4)); row += 1
        self.busy_buttons = []
        for text, command in (('Unlock key', self.unlock_key), ('Test connection', self.test), ('Scan', self.scan),
                              ('Check saved evidence', self.verify)):
            b = ttk.Button(buttons, text=text, command=command)
            b.pack(side='left', padx=(0, 6))
            self.busy_buttons.append(b)
        self.stop_button = ttk.Button(buttons, text='Stop', command=self.stop, state='disabled')
        self.stop_button.pack(side='left')

        pages = ttk.Frame(frame)
        pages.grid(row=row, column=0, columnspan=3, sticky='w', pady=(0, 6)); row += 1
        ttk.Label(pages, text='Latest scan:').pack(side='left', padx=(0, 6))
        for text, name in (('Report', 'report.html'), ('Timeline', 'timeline.html'), ('Vulnerabilities', 'vulnerabilities.html')):
            b = ttk.Button(pages, text=text, command=lambda n=name: self.open_page(n))
            b.pack(side='left', padx=(0, 6))
            self.busy_buttons.append(b)
        for text, command in (('Reviews / mark safe', lambda: self.open_window('reviews')), ('Checklist', self.checklist)):
            b = ttk.Button(pages, text=text, command=command)
            b.pack(side='left', padx=(0, 6))
            self.busy_buttons.append(b)
        ttk.Button(pages, text='Evidence folder', command=self.open_evidence).pack(side='left')

        ttk.Button(pages, text='Copy report path', command=self.copy_page).pack(side='left')
        # The tools that change the website, each with its own window, checks and undo.
        fixes = ttk.Frame(frame)
        fixes.grid(row=row, column=0, columnspan=3, sticky='w', pady=(0, 6)); row += 1
        ttk.Label(fixes, text='Clean up:').pack(side='left', padx=(0, 6))
        for text, kind in (('Quarantine', 'quarantine'), ('Clean copies', 'replace'), ('Database fixes', 'dbfix')):
            b = ttk.Button(fixes, text=text, command=lambda k=kind: self.open_window(k))
            b.pack(side='left', padx=(0, 6))
            self.busy_buttons.append(b)

        self.status = tk.StringVar(value='Fill in the connection, then press Test connection.')
        ttk.Label(frame, textvariable=self.status, font=('Segoe UI', 10, 'bold')).grid(row=row, column=0, columnspan=3, sticky='w'); row += 1
        self.progress = ScanProgress(frame)
        self.progress.grid(row=row, column=0, columnspan=3, sticky='ew')
        self.progress.grid_remove()
        row += 1
        self.output = tk.Text(frame, height=11, wrap='word', font=('Consolas', 9), state='disabled')
        self.output.grid(row=row, column=0, columnspan=3, sticky='nsew')
        frame.rowconfigure(row, weight=1)
        root.protocol('WM_DELETE_WINDOW', self.close)
        root.after(100, self.pump)

    def baseline(self):
        if self.process:
            messagebox.showinfo('Baseline', 'Wait for the current operation to finish.')
            return
        evidence = self.evidence()
        host = self.v['user'].get().strip() + '@' + self.v['server'].get().strip()
        root = self.v['root'].get().strip()
        try:
            site = remote.site_directory(evidence, host, root)
            runs = sorted((p for p in site.glob('*') if remote.RUN_FOLDER.fullmatch(p.name)
                           and (p / 'EVIDENCE.json').is_file() and (p / 'file-inventory.json').is_file()),
                          reverse=True)
        except (OSError, ValueError) as error:
            messagebox.showerror('Baseline', str(error))
            return
        top = tk.Toplevel(self.root)
        top.title('Compare saved scans')
        top.transient(self.root)
        frame = ttk.Frame(top, padding=18)
        frame.pack(fill='both', expand=True)
        frame.columnconfigure(0, weight=1)
        ttk.Label(frame, text='Compare saved scans', font=('Segoe UI', 15, 'bold'),
                  foreground='#18365D').grid(row=0, columnspan=2, sticky='w')
        hint = (f'{len(runs)} saved scans for {site.name}' if runs else
                'Browse to two scan folders containing report.json and file-inventory.json.')
        ttk.Label(frame, text=hint).grid(row=1, columnspan=2, sticky='w', pady=(3, 10))
        choices = {stamp_text(p.name) + '   •   ' + p.name[-6:]: p for p in runs}
        selected = [tk.StringVar(), tk.StringVar(value=next(iter(choices), ''))]
        def browse(index):
            path = filedialog.askdirectory(parent=top, title='Choose a scan folder', mustexist=True,
                                           initialdir=site if site.is_dir() else evidence)
            if path:
                if not all((Path(path) / name).is_file() for name in ('report.json', 'file-inventory.json')):
                    messagebox.showwarning('Baseline', 'Choose a single scan folder containing report.json and file-inventory.json.', parent=top)
                    return
                selected[index].set(path)
        for i, title in enumerate(('Trusted baseline', 'Scan to check')):
            ttk.Label(frame, text=title, font=('Segoe UI', 10, 'bold')).grid(row=2+i*2, sticky='w')
            box = ttk.Combobox(frame, textvariable=selected[i], values=list(choices), state='readonly', width=56)
            box.grid(row=3+i*2, column=0, sticky='ew', pady=(4, 12))
            ttk.Button(frame, text='Browse…', command=lambda n=i: browse(n)).grid(row=3+i*2, column=1, padx=(8, 0), pady=(4, 12))
        ttk.Label(frame, text='Use two scans of the same site. Choose a baseline you trust. Identical findings '
                  'can move to Info even if the earlier copy was infected.', foreground='#874800',
                  wraplength=455).grid(row=6, columnspan=2, sticky='w')
        ttk.Label(frame, text='Works offline. Both original scans stay unchanged.', foreground='#087453'
                  ).grid(row=7, columnspan=2, sticky='w', pady=(8, 16))
        def compare():
            if not all(v.get() for v in selected):
                messagebox.showinfo('Baseline', 'Choose both scan folders.', parent=top)
                return
            first, second = (choices.get(v.get(), Path(v.get())).resolve() for v in selected)
            if first == second:
                messagebox.showinfo('Baseline', 'Choose two different scans.', parent=top)
                return
            output = evidence / 'comparisons' / (time.strftime('%Y%m%d-%H%M%S') + '-' + os.urandom(3).hex())
            def done(code):
                if code == 0:
                    self.show_page(output / 'comparison.html')
                else:
                    self.status.set('Comparison stopped. See the activity log below.')
            top.destroy()
            self.run(worker_command('compare-saved') + ['--baseline', str(first), '--current', str(second),
                     '--output', str(output)], 'Comparing saved scans', done)
        ttk.Button(frame, text='Cancel', command=top.destroy).grid(row=8, column=0, sticky='e', padx=8)
        ttk.Button(frame, text='Compare', command=compare).grid(row=8, column=1)
        top.bind('<Escape>', lambda event: top.destroy())
        top.grab_set()

    def about(self):
        window = tk.Toplevel(self.root)
        window.withdraw()
        window.title('About WP Sentinel')
        window.transient(self.root)
        window.resizable(False, False)
        navy, white, green = '#18365D', '#FFFFFF', '#087453'
        window.configure(background=white)

        def visit(url):
            try:
                if webbrowser.open_new(url):
                    return
            except (OSError, webbrowser.Error):
                pass
            messagebox.showwarning('About WP Sentinel', 'Could not open the browser. Visit ' + url, parent=window)

        header = tk.Frame(window, bg=navy, padx=22, pady=17)
        header.pack(fill='x')
        scale = float(window.tk.call('tk', 'scaling')) * 0.75
        shield = tk.Canvas(header, width=round(46 * scale), height=round(52 * scale),
                           bg=navy, highlightthickness=0)
        shield.pack(side='left', padx=(0, 15))
        shield.create_polygon(23, 1, 44, 9, 43, 29, 36, 41, 23, 51, 10, 41, 3, 29, 2, 9, fill='#15966D')
        shield.create_line(13, 25, 20, 32, 34, 17, fill=white, width=4 * scale, capstyle='round', joinstyle='round')
        shield.scale('all', 0, 0, scale, scale)
        tk.Label(header, text='WP Sentinel', bg=navy, fg=white, font=('Segoe UI', 18, 'bold')).pack(anchor='w')
        credit = tk.Frame(header, bg=navy)
        credit.pack(anchor='w')
        tk.Label(credit, text=f'ver {sentinel.VERSION}  by', bg=navy, fg='#DAE7F5', font=('Segoe UI', 10)).pack(side='left')
        author = tk.Button(credit, text='Robert Palmer', font=('Segoe UI', 10, 'underline'), cursor='hand2',
                           bg=navy, fg='#88F0CB', activebackground=navy, activeforeground=white,
                           relief='flat', bd=0, padx=3, pady=0, command=lambda: visit('https://madebyrobert.co.uk'))
        author.pack(side='left')
        tk.Label(window, text='Support / Feature Requests / Bug Reports', bg=white, fg=navy,
                 font=('Segoe UI', 10, 'bold')).pack(padx=25, pady=(19, 10))
        def open_guide():
            try:
                os.startfile(str(WINDOWS_GUIDE))
            except FileNotFoundError:
                messagebox.showwarning('Windows User Guide',
                                       'Extract the full portable ZIP again. Keep Windows User Guide.pdf '
                                       'beside Start WP Sentinel.bat.', parent=window)
            except OSError:
                messagebox.showwarning('Windows User Guide',
                                       f'Choose a PDF reader to open this file:\n\n{WINDOWS_GUIDE}', parent=window)

        actions = tk.Frame(window, bg=white)
        actions.pack(pady=(0, 18))
        contact = tk.Button(actions, text='Get in touch  ↗', font=('Segoe UI', 10, 'bold'), bg=green, fg=white,
                            activebackground='#055E43', activeforeground=white, cursor='hand2', relief='flat',
                            bd=0, padx=16, pady=5, command=lambda: visit('https://wp-sentinel.co.uk/#contact'))
        contact.pack(side='left')
        if os.name == 'nt' and HERE.name == 'app' and Path(sys.base_prefix) == HERE / 'runtime':
            guide = tk.Button(actions, text='User Guide (PDF)', font=('Segoe UI', 10, 'bold'),
                              bg='#E6EEF7', fg=navy, activebackground='#D5E3F3', activeforeground=navy,
                              cursor='hand2', relief='flat', bd=0, padx=12, pady=5, command=open_guide)
            guide.pack(side='left', padx=(10, 0))
            guide.bind('<Return>', lambda event: event.widget.invoke())
        footer = tk.Frame(window, bg='#F0F4F8', padx=15, pady=10)
        footer.pack(fill='x')
        tk.Label(footer, text='Copyright © - 2026 Robert Palmer', font=('Segoe UI', 9),
                 bg='#F0F4F8', fg='#425773').pack(side='left')
        close = ttk.Button(footer, text='Close', command=window.destroy, width=8)
        close.pack(side='right', padx=(16, 0))
        window.bind('<Escape>', lambda event: window.destroy())
        for button in (author, contact, close):
            button.bind('<Return>', lambda event: event.widget.invoke())
        window.update_idletasks()
        x = self.root.winfo_rootx() + (self.root.winfo_width() - window.winfo_reqwidth()) // 2
        y = self.root.winfo_rooty() + (self.root.winfo_height() - window.winfo_reqheight()) // 2
        window.geometry(f'+{x}+{y}')
        window.deiconify()
        window.grab_set()
        close.focus_set()

    # Settings hold paths and names only, never keys or passwords.
    def load_settings(self):
        try:
            value = json.loads(SETTINGS.read_text(encoding='utf-8'))
            return value if isinstance(value, dict) else {}
        except (OSError, ValueError):
            return {}

    def settings_values(self):
        value = {name: var.get().strip() for name, var in self.v.items()}
        value['options'] = {name: var.get() for name, var in self.o.items()}
        return value

    def save_settings(self):
        try:
            desktop.save_json(SETTINGS, self.settings_values())
        except OSError:
            pass

    def export_settings(self):
        path = filedialog.asksaveasfilename(title='Save site configuration', defaultextension='.json',
                                            filetypes=[('Site configuration', '*.json')])
        if path:
            try:
                desktop.save_json(path, self.settings_values())
                self.status.set('Configuration saved to ' + path)
            except OSError as error:
                messagebox.showerror('Save configuration', str(error))

    def import_settings(self):
        if self.process or self.windows:
            messagebox.showinfo('Load configuration', 'Finish the current operation and close the site windows first.')
            return
        path = filedialog.askopenfilename(title='Load site configuration', filetypes=[('Site configuration', '*.json')])
        if not path:
            return
        try:
            candidate = Path(path)
            if candidate.stat().st_size > 65536:
                raise ValueError('This file is too large for a site configuration.')
            config = json.loads(candidate.read_text('utf-8-sig'))
            if not isinstance(config, dict) or not {'server', 'user', 'root'} <= config.keys():
                raise ValueError('Choose a WP Sentinel desktop configuration.')
            values = {k: config.get(k, {'port': '22', 'evidence': str(DEFAULT_EVIDENCE)}.get(k, '')) for k in self.v}
            options = config.get('options', {})
            if not all(isinstance(v, str) for v in values.values()) or not isinstance(options, dict):
                raise ValueError('Invalid configuration fields.')
            if any(type(options.get(k, False)) is not bool for k in self.o):
                raise ValueError('Invalid scan options.')
            for key, value in values.items():
                self.v[key].set(value)
            for key, variable in self.o.items():
                variable.set(options.get(key, key != 'database'))
            self.last_page = None
            self.save_settings()
            self.status.set('Configuration loaded from ' + path)
        except (ValueError, OSError) as error:
            messagebox.showerror('Load configuration', str(error))

    def pick_key(self):
        path = filedialog.askopenfilename(title='Choose your SSH private key', initialdir=Path.home() / '.ssh')
        if path:
            self.v['key'].set(path)

    def pick_vuln_key(self):
        path = filedialog.askopenfilename(title='Choose the file holding your Wordfence key', initialdir=Path.home() / '.ssh')
        if path:
            self.v['vuln_key'].set(path)

    def pick_evidence(self):
        path = filedialog.askdirectory(title='Choose the evidence folder', initialdir=self.v['evidence'].get() or HERE)
        if path:
            self.v['evidence'].set(path)

    def settings(self, require_root=True):
        """The checked connection details, or None after telling the user what to fix."""
        user, server, root = (self.v[n].get().strip() for n in ('user', 'server', 'root'))
        key = self.v['key'].get().strip()
        problem = None
        if not USER.fullmatch(user):
            problem = 'Enter the SSH username from your host, such as u1234-abcd.'
        elif not SERVER.fullmatch(server):
            problem = 'Enter the server name, such as uk80.siteground.eu, without https:// or a folder.'
        elif not self.v['port'].get().strip().isdigit() or not 0 < int(self.v['port'].get()) < 65536:
            problem = 'Enter the SSH port number, such as 18765 or 22.'
        elif key and not Path(key).is_file():
            problem = 'The private key file was not found.'
        elif require_root and not remote.valid_remote_root(root):
            problem = 'Enter the site folder on the server as a full path starting with /.'
        if problem:
            messagebox.showwarning('WP Sentinel', problem)
            return None
        self.save_settings()
        return dict(target=user + '@' + server, port=str(int(self.v['port'].get())), key=os.path.abspath(key) if key else '', root=root)

    def ssh_base(self, s):
        return ['ssh', '-p', s['port']] + (['-i', s['key']] if s['key'] else [])

    def connection_args(self, s):
        return ['--host', s['target'], '--port', s['port']] + (['--identity', s['key']] if s['key'] else [])

    def evidence(self):
        return Path(os.path.abspath(self.v['evidence'].get().strip() or DEFAULT_EVIDENCE))

    # Output -----------------------------------------------------------------------------------
    def write(self, text):
        output = self.view.output
        output.configure(state='normal')
        output.insert('end', text)
        output.see('end')
        output.configure(state='disabled')

    def views(self):
        return [self] + list(self.windows.values())

    def pump(self):
        try:
            # Keep the clock and Stop button responsive during bursts of output.
            for _ in range(200):
                kind, value = self.lines.get_nowait()
                if kind == 'line':
                    if not self.progress.active or not self.progress.consume(value):
                        self.write(value)
                else:
                    self.finished(value)
        except queue.Empty:
            pass
        self.progress.tick()
        self.root.after(100, self.pump)

    def run(self, argv, title, done=None, view=None):
        """Run a command in the background, showing its output in view: this window unless another is given.
        Only one runs at a time, since scans, quarantine and clean copies for a site must not overlap."""
        if self.process:
            messagebox.showinfo('WP Sentinel', 'Something is already running. Wait for it to finish, or press Stop.')
            return
        self.view = view or self
        if self.view is self and '--progress' not in argv:
            self.progress.grid_remove()
        self.view.output.configure(state='normal')
        self.view.output.delete('1.0', 'end')
        self.view.output.configure(state='disabled')
        self.view.status.set(title + '…')
        self.done = done
        for window in self.views():
            for b in window.busy_buttons:
                b.configure(state='disabled')
        self.view.stop_button.configure(state='normal')
        env = dict(os.environ, PYTHONIOENCODING='utf-8', PYTHONUNBUFFERED='1')
        try:
            self.process = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                                            cwd=HERE, env=env, creationflags=QUIET)
        except OSError as error:
            self.lines.put(('line', 'Could not start: ' + str(error) + '\n'))
            self.lines.put(('done', -1))
            return
        def reader(process):
            for raw in process.stdout:
                # Part of this comes from the host, so control characters are not passed on.
                self.lines.put(('line', CONTROL_TEXT.sub('?', raw.decode('utf-8', 'replace').replace('\r\n', '\n'))))
            self.lines.put(('done', process.wait()))
        threading.Thread(target=reader, args=(self.process,), daemon=True).start()

    def finished(self, code):
        self.process = None
        if self.progress.active:
            self.progress.finish(code)
        for window in self.views():
            for b in window.busy_buttons:
                b.configure(state='normal')
        self.view.stop_button.configure(state='disabled')
        for window in self.windows.values():
            window.refresh()
        done, self.done = self.done, None
        if done:
            done(code)
        else:
            self.view.status.set('Finished.' if code == 0 else 'Stopped with a problem (exit ' + str(code) + '). See the messages below.')

    def stop(self, question=None):
        if self.process and messagebox.askyesno('WP Sentinel', question or 'Stop now? A scan stopped part way can leave its temporary folder on the server. '
                                                'Its name starts with .sentinel-run- in your home folder there; you can delete it.'):
            if self.progress.active:
                self.progress.cancelled = True
            self.process.terminate()

    def close(self):
        if self.process and not messagebox.askyesno('WP Sentinel', 'Something is still running. Stop it and close?'):
            return
        if self.process:
            self.process.terminate()
        self.root.destroy()

    def console(self, title, argv):
        """Open a console window for steps that ask questions: a passphrase, or a first-time server check."""
        if os.name == 'nt':
            subprocess.Popen([console_python(), '-I', '-c', CONSOLE_STEP, title] + argv, creationflags=subprocess.CREATE_NEW_CONSOLE)
        else:
            messagebox.showinfo('WP Sentinel', 'Run this in a terminal:\n\n' + ' '.join(argv))

    # Actions ----------------------------------------------------------------------------------
    def unlock_key(self):
        key = self.v['key'].get().strip()
        if not key or not Path(key).is_file():
            messagebox.showwarning('WP Sentinel', 'Choose your private key file first.')
            return
        try:
            state = subprocess.run(['ssh-add', '-l'], capture_output=True, timeout=20, creationflags=QUIET).returncode
        except (OSError, subprocess.TimeoutExpired):
            state = 2
        if state == 2:
            messagebox.showwarning('WP Sentinel', 'The OpenSSH Authentication Agent is not running, so a key with a passphrase cannot be unlocked for scans.\n\n'
                                   'Ask whoever looks after this computer to set the "OpenSSH Authentication Agent" service to start automatically, '
                                   'or see "UNLOCKING YOUR KEY" in documentation/APP.txt. A key without a passphrase does not need this.')
            return
        self.console('Unlock your SSH key. Type its passphrase when asked; nothing shows as you type.', ['ssh-add', key])
        self.status.set('Type your passphrase in the window that opened, then press Test connection.')

    def test(self):
        s = self.settings(require_root=False)
        if not s:
            return
        argv = self.ssh_base(s) + ['-o', 'BatchMode=yes', '-T', s['target'], "python3 -c \"print('Python found on the server')\""]
        def done(code):
            text = self.output.get('1.0', 'end')
            if code == 0:
                self.status.set('Connected. Ready to scan.')
            elif 'REMOTE HOST IDENTIFICATION HAS CHANGED' in text:
                # SSH refuses outright here: there is nothing to type yes to.
                self.changed_server(s, text)
            elif 'Host key verification failed' in text or 'host key' in text.lower():
                self.status.set('This computer has not met this server before.')
                if messagebox.askyesno('WP Sentinel', 'This computer has not connected to this server before, so SSH needs you to confirm it once.\n\n'
                                       'Open a window to do that? It shows the server\'s fingerprint. If your host publishes its fingerprint, '
                                       'check they match, then type yes.'):
                    self.console('Confirm the server. Type yes if the fingerprint is right; then this window can be closed.',
                                 self.ssh_base(s) + ['-T', s['target'], 'exit'])
            elif 'Load key' in text and 'invalid format' in text:
                self.status.set('Your private key file could not be read. Check you chose the private key, not the public one. '
                                'If you pasted it into Notepad, it must end with a line break after the END line.')
            elif 'Permission denied' in text:
                self.status.set('The server refused the login. Check the username and key, or press Unlock key first.')
            elif code == -1:
                self.status.set('SSH is not installed or could not start.')
            else:
                self.status.set('Could not connect. Check the server name and port (SSH, not FTP). See the messages below.')
        self.run(argv, 'Connecting', done)
        # Windows ssh has no quick connect timeout, so a wrong port is caught here instead.
        self.root.after(60000, lambda p=self.process: p and p.poll() is None and p is self.process and (p.terminate(), self.lines.put(('line', 'No answer after 60 seconds: check the port.\n'))))

    def changed_server(self, s, text):
        """The server presented a different identity from the one this computer remembers."""
        self.status.set('The server is not the one this computer remembers, so SSH refused to connect.')
        found = re.search(r'SHA256:[A-Za-z0-9+/]+', text)
        name = s['target'].split('@', 1)[1]
        entry = name if s['port'] == '22' else f'[{name}]:{s["port"]}'
        if not messagebox.askyesno('WP Sentinel', 'The server is not the one this computer remembers, so SSH refused to connect.\n\n'
                                   'Usually this is harmless: your host has moved your site to a new server. Rarely, it means someone is '
                                   'intercepting the connection. So before carrying on, ask your host whether your site was moved recently.\n\n'
                                   + (f'The server now gives this fingerprint:\n{found[0]}\n\n' if found else '')
                                   + 'Once you are sure, remove the old record? Then press Test connection again and confirm the new server, '
                                   'as for a first connection.', icon='warning', default='no'):
            return
        try:
            # ssh-keygen keeps the previous list as known_hosts.old.
            result = subprocess.run(['ssh-keygen', '-R', entry], capture_output=True, timeout=20, creationflags=QUIET)
        except (OSError, subprocess.TimeoutExpired):
            result = None
        if result is not None and result.returncode == 0:
            self.status.set('Old record removed. Press Test connection, and confirm the new server when asked.')
        else:
            self.status.set('The old record could not be removed. See "IF IT GOES WRONG" in documentation/APP.txt.')

    def scan_arguments(self, s):
        argv = worker_command('scan') + self.connection_args(s) + ['--root', s['root'], '--evidence-dir', str(self.evidence()), '--unattended']
        argv += [flag for name, _, flag in OPTIONS if self.o[name].get()]
        vuln_key = self.v['vuln_key'].get().strip()
        if vuln_key:
            if not Path(vuln_key).is_file():
                messagebox.showwarning('WP Sentinel', 'The Wordfence key file was not found.')
                return
            argv += ['--vuln-key-file', os.path.abspath(vuln_key)]
        return argv

    def scan(self):
        if self.process:
            return
        s = self.settings()
        argv = self.scan_arguments(s) if s else None
        if not argv:
            return
        def done(code):
            if self.progress.cancelled:
                self.status.set('Scan stopped. See the activity log below.')
            elif code == 0:
                self.status.set('Report sealed. See the log for incomplete checks.' if self.progress.partial else 'Report sealed. Opening the report.')
                self.open_page('report.html')
            elif code == 3:
                self.status.set('Report sealed. See “Coverage and limitations” in the report for details.')
                self.open_page('report.html')
            else:
                self.status.set('The scan did not finish (exit ' + str(code) + '). See the messages below.')
        argv.append('--progress')
        self.progress.begin(argv)
        self.run(argv, 'Scan in progress', done)

    def schedule(self):
        settings = self.settings()
        if not settings:
            return
        if self.process:
            messagebox.showinfo('Daily scan', 'Wait for the current operation to finish.')
            return
        if 'schedule' in self.windows:
            self.windows['schedule'].top.lift()
            return
        self.windows['schedule'] = ScheduleWindow(self, settings)

    def verify(self):
        self.run(worker_command('verify') + ['--evidence-dir', str(self.evidence())], 'Checking saved evidence')

    def latest_run(self):
        """Newest run folder with a report for this site. Found on disk, not read from the scan's output."""
        s = self.settings()
        if not s:
            return None
        try:
            site_dir = remote.site_directory(self.evidence(), s['target'], s['root'])
        except (ValueError, OSError) as error:
            messagebox.showerror('Evidence folder', str(error))
            return None
        runs = sorted(p for p in site_dir.glob('*') if p.is_dir() and remote.RUN_FOLDER.fullmatch(p.name) and (p / 'report.html').is_file()) if site_dir.is_dir() else []
        if not runs:
            messagebox.showinfo('WP Sentinel', 'No finished scan of this site was found in the evidence folder.')
            return None
        return runs[-1]

    def open_page(self, name):
        run_dir = self.latest_run()
        if not run_dir:
            return
        # The report page is built here from the sealed report, with your reviews applied.
        page = remote.render_view(run_dir) if name == 'report.html' else run_dir / name
        if not page.is_file():
            messagebox.showinfo('WP Sentinel', {'timeline.html': 'The latest scan has no timeline.',
                                                'vulnerabilities.html': 'The latest scan has no vulnerability check. Add a Wordfence key file and scan again.'}.get(name, name + ' was not found.'))
            return
        self.show_page(page)

    def show_page(self, page):
        self.last_page = (self.settings_values(), page)
        try:
            opened = desktop.browser_open(page)
        except (OSError, ValueError, subprocess.SubprocessError):
            opened = False
        self.status.set(('Opened in browser: ' if opened else 'Open this path in your browser: ') + str(page))
        if not opened:
            self.copy_page()

    def copy_page(self):
        if self.last_page and self.last_page[0] == self.settings_values() and self.last_page[1].is_file():
            page = self.last_page[1]
        else:
            run = self.latest_run()
            if not run:
                return
            page = remote.render_view(run)
        self.root.clipboard_clear()
        self.root.clipboard_append(str(page.resolve()))
        self.status.set('Path copied. Paste it into your browser: ' + str(page))

    def checklist(self):
        run_dir = self.latest_run()
        if not run_dir:
            return
        page = run_dir.parent / ('checklist-' + run_dir.name) / 'checklist.html'
        if page.is_file():
            self.show_page(page)
            return
        def done(code):
            if code == 0 and page.is_file():
                self.status.set('Checklist made.')
                self.show_page(page)
            else:
                self.status.set('Could not make the checklist. See the messages below.')
        self.run(worker_command('checklist') + ['--run', str(run_dir)], 'Making the checklist', done)

    def open_window(self, kind):
        """The reviews, quarantine, clean copies or database fixes window for the latest scan."""
        if kind in self.windows:
            self.windows[kind].top.lift()
            return
        s = self.settings()
        run_dir = self.latest_run() if s else None
        if not run_dir:
            return
        if not (run_dir / 'EVIDENCE.json').is_file():
            messagebox.showinfo('WP Sentinel', 'The latest scan was not sealed, so it cannot be used for this. Scan again.')
            return
        self.windows[kind] = ReviewWindow(self, run_dir, s) if kind == 'reviews' else ListWindow(self, s, run_dir, kind)

    def site_code(self):
        if self.process or self.windows:
            messagebox.showinfo('Site code', 'Finish the current operation and close the site windows first.')
            return
        s = self.settings()
        if not s:
            return
        try:
            parent = self.evidence()
            folder = remote.site_directory(parent, s['target'], s['root'])
            base = remote.site_basename(s['target'], s['root'])
            code = simpledialog.askstring('Site code', f"{s['target']}\n{s['root']}\n\n"
                f"Enter a short code for this site's evidence folder, e.g. GRS.\nExample: GRS__{base}\n\n"
                'This renames the local folder with its history. Leave blank to remove the code.\n'
                'If a daily scan uses an older Sentinel version, resave its schedule in this version.',
                initialvalue=folder.name[:-len(base)-2] if folder.name != base else '', parent=self.root)
            if code is None:
                return
            folder = remote.label_site(parent, s['target'], s['root'], code.strip())
            self.last_page = None
            self.status.set('Site evidence folder: ' + folder.name)
        except (ValueError, OSError) as error:
            messagebox.showerror('Site code', str(error))

    def open_evidence(self):
        folder = self.evidence()
        if not folder.is_dir():
            messagebox.showinfo('WP Sentinel', 'The evidence folder does not exist yet. It is made by the first scan.')
        elif os.name == 'nt':
            os.startfile(folder)
        else:
            webbrowser.open(folder.as_uri())

def tick_box_image(master, ticked):
    """A tick box drawn like the Windows ones on the main window: grey-edged when empty,
    blue with a white tick when ticked. Sized for the screen's scaling."""
    scale = float(master.tk.call('tk', 'scaling')) / (96 / 72)
    size = max(13, round(14 * scale))
    blue, grey, white = '#0067C0', '#666666', '#FFFFFF'
    img = tk.PhotoImage(master=master, width=size, height=size)
    img.put(blue if ticked else grey, to=(0, 0, size, size))
    img.put(blue if ticked else white, to=(1, 1, size - 1, size - 1))
    for x, y in ((0, 0), (size - 1, 0), (0, size - 1), (size - 1, size - 1)):
        img.transparency_set(x, y, True)
    if ticked:
        s, pen = size / 14, max(2, round(1.6 * size / 14))
        points = ((3.2, 7.2), (6, 10), (11, 4.2))
        for (x1, y1), (x2, y2) in zip(points, points[1:]):
            steps = int(max(abs(x2 - x1), abs(y2 - y1)) * s * 2) + 1
            for i in range(steps + 1):
                x, y = int((x1 + (x2 - x1) * i / steps) * s), int((y1 + (y2 - y1) * i / steps) * s)
                img.put(white, to=(x, y, min(size - 1, x + pen), min(size - 1, y + pen)))
    return img
PRIORITIES = (('high', 'High priority only'), ('medium', 'High and medium'), ('review', 'Everything that needs review'))
# The words each window uses. The steps behind them are the same: make a list, check it, apply it, undo it.
WORDS = {
    'quarantine': dict(
        title='WP Sentinel: quarantine', name='quarantine',
        intro='Quarantine moves files out of your website into a private folder on your hosting account, outside the website. Nothing is deleted, '
              'and you can put files back. Back up your site first: removing a file that a plugin or theme needs can break the site.',
        do_tab='Move files out', do_tick='Move', do_button='Move the ticked files', doing='Moving files out of the website', ready='{} files are ready to move. Press Move the ticked files.',
        confirm='Move {} files out of the website?\n\nHave you backed up the site? Removing a file that a plugin or theme needs can break the site. '
                'You can put files back from the Put files back tab.\n\nCheck your site straight afterwards.',
        skip='Leave files that have changed since the scan, and move the rest', done='Done. Check your site now, then run a new scan from the main window. '
             'Moving files does not clear caches, end logins or close the way in.', none_ready='No files are ready to move. Ones already moved are listed under Put files back.',
        undo_tab='Put files back', undo_tick='Put back', undo_when='Moved (UTC)', undo_button='Put back the ticked files', undoing='Putting files back',
        undo_intro='Files this list has moved. Putting a file back makes it active again, including any malware in it.',
        undo_ready='{} files are ready to put back. Press Put back the ticked files.', undo_confirm='Put back {} files?\n\nThey become active on your website again, including any malware in them.',
        undone='Files put back. Check your site.', counted='moved out now', stop='Stop now? Files already moved stay moved. Check the list again afterwards: it carries on safely from where it stopped.'),
    'replace': dict(
        title='WP Sentinel: clean copies', name='clean copies',
        intro='Clean copies swap changed WordPress, plugin and theme files for verified copies from WordPress.org, in your site\'s language. Each original is kept '
              'in a private folder on your hosting account, so you can change it back. A clean copy overwrites any edits made to that file on purpose. Back up your site first.',
        do_tab='Swap in clean copies', do_tick='Swap', do_button='Swap the ticked files', doing='Swapping in clean copies', ready='{} files are ready to swap. Press Swap the ticked files.',
        confirm='Swap {} files for clean copies?\n\nHave you backed up the site? Any edits made to these files on purpose will be replaced. '
                'You can change them back from the Change back tab.\n\nCheck your site straight afterwards.',
        skip='Leave files that have changed since the scan, and swap the rest', done='Done. Check your site now, then run a new scan from the main window. '
             'Clean copies do not clear caches, end logins or close the way in.', none_ready='No files are ready to swap. Ones already swapped are listed under Change back.',
        undo_tab='Change back', undo_tick='Change back', undo_when='Swapped (UTC)', undo_button='Change back the ticked files', undoing='Changing files back to the originals',
        undo_intro='Files this list has swapped. Changing a file back brings back the original, including any malware in it.',
        undo_ready='{} files are ready to change back. Press Change back the ticked files.',
        undo_confirm='Change {} files back to the originals?\n\nThe originals become active on your website again, including any malware in them.',
        undone='Files changed back. Check your site.', counted='swapped now', stop='Stop now? Files already swapped stay swapped. Check the list again afterwards: it carries on safely from where it stopped.'),
    'dbfix': dict(
        title='WP Sentinel: database fixes', name='database fixes',
        intro='Database fixes remove pieces of flagged code, such as a script, a hidden frame or a block of PHP, from entries in your website\'s database. '
              'Only the pieces you tick are removed; everything else in the entry stays exactly as it is. Each original is kept in a private folder on your '
              'hosting account, so you can put it back. Back up your database first, and only remove code you are sure is not yours.',
        do_tab='Remove code', do_tick='Remove', do_button='Remove the ticked code', doing='Removing the chosen code from the database', ready='{} database entries are ready to fix. Press Remove the ticked code.',
        confirm='Remove the ticked code from {} database entries?\n\nHave you backed up the database? Removing code your site relies on, such as your own '
                'analytics or a widget, will stop that feature working. You can put entries back from the Put back tab.\n\nAfterwards, clear every cache and check your site.',
        skip='Leave entries that have changed since the scan, and fix the rest', done='Done. Now clear every cache: your host\'s page cache and object cache (Memcached), '
             'and your page builder\'s cache. Until then the old content can still be served. Then check your site and scan again.',
        none_ready='No entries are ready to fix. Ones already fixed are listed under Put back.',
        undo_tab='Put back', undo_tick='Put back', undo_when='Fixed (UTC)', undo_button='Put back the ticked entries', undoing='Putting the original database values back',
        undo_intro='Database entries this list has changed. Putting one back restores the entry exactly as it was, including any malware in it. '
                   'An entry edited since it was fixed is left alone.',
        undo_ready='{} entries are ready to put back. Press Put back the ticked entries.',
        undo_confirm='Put {} database entries back exactly as they were?\n\nThe code that was removed becomes active again, including any malware in it.',
        undone='Entries put back. Clear every cache, then check your site.', counted='fixed now',
        stop='Stop now? Entries already fixed stay fixed. Check the list again afterwards: it carries on safely from where it stopped.'),
}

def source_text(label):
    """replace.py's label for a clean copy, such as wordpress.org-plugin-hello-dolly-1.7.2, in plain words."""
    match = re.fullmatch(r'wordpress\.org-core-(.+)', label)
    if match:
        return 'WordPress.org: WordPress ' + match[1]
    match = re.fullmatch(r'wordpress\.org-(?:plugin|theme)-(.+)-([^-]+)', label)
    if match:
        return f'WordPress.org: {match[1]} {match[2]}'
    match = re.fullmatch(r'your-zip-(?:plugin|theme)-(.+)', label)
    return 'Your own ZIP: ' + match[1] if match else label

def stamp_text(name):
    """batch-20261105T100000Z-abcdef or 20261105T100000Z-abcdef as 05 Nov 2026 10:00 UTC."""
    match = re.search(r'(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})', name)
    months = 'Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec'.split()
    return f'{match[3]} {months[int(match[2]) - 1]} {match[1]} {match[4]}:{match[5]} UTC' if match and 1 <= int(match[2]) <= 12 else name

class ListWindow:
    """Quarantine or clean copies for the files a scan found, and undoing either. Every step runs sentinel-remote.py,
    and the buttons that change the website only unlock after checking that exact list. See documentation/APP.txt."""
    def __init__(self, app, s, run_dir, kind):
        self.app, self.s, self.run_dir, self.kind = app, s, run_dir, kind
        self.words = w = WORDS[kind]
        self.steps = remote.KINDS[kind]
        self.lists = run_dir.parent / self.steps['folder']
        self.folder = None
        self.back_chosen, self.back_seen = set(), set()
        self.top = top = tk.Toplevel(app.root)
        top.title(w['title'])
        # Database rows describe code in words, which needs more room.
        top.minsize(1100 if kind == 'dbfix' else 860, 720)
        # Big enough rows for the tick boxes to be easy to see and click.
        ttk.Style(top).configure('Treeview', rowheight=24, font=('Segoe UI', 10))
        self.boxes = {True: tick_box_image(top, True), False: tick_box_image(top, False)}
        frame = ttk.Frame(top, padding=12)
        frame.pack(fill='both', expand=True)
        frame.columnconfigure(0, weight=1)
        self.busy_buttons = []
        def button(parent, text, command):
            b = ttk.Button(parent, text=text, command=command)
            b.pack(side='left', padx=(0, 6))
            self.busy_buttons.append(b)
            return b

        ttk.Label(frame, text=s['target'] + '   ' + s['root'], foreground='#666').grid(row=0, column=0, sticky='w')
        ttk.Label(frame, wraplength=820, justify='left', text=w['intro']).grid(row=1, column=0, sticky='w', pady=(4, 8))

        make = ttk.LabelFrame(frame, text='Make a list from the latest scan, ' + stamp_text(run_dir.name), padding=8)
        make.grid(row=2, column=0, sticky='ew')
        self.priority = tk.StringVar(value='high')
        self.critical = tk.BooleanVar(value=False)
        if kind == 'quarantine':
            for value, text in PRIORITIES:
                ttk.Radiobutton(make, text=text, value=value, variable=self.priority).pack(side='left', padx=(0, 12))
            ttk.Checkbutton(make, text='Include files WordPress needs to run (not advised)', variable=self.critical).pack(side='left', padx=(0, 12))
        elif kind == 'dbfix':
            ttk.Label(make, wraplength=640, justify='left', text='The scan must have checked the database. Each line in the list is one piece of code. '
                      'Findings you have marked as reviewed are left out, so review the ones that are yours first.').pack(side='left', padx=(0, 12))
        else:
            ttk.Label(make, wraplength=640, justify='left', text='For the best list, the scan should compare WordPress core files, plugins and themes with '
                      'official copies. For files already moved out, open the Quarantined tab below.').pack(side='left', padx=(0, 12))
        button(make, 'Make a list', self.make_list)

        chooser = ttk.Frame(frame)
        chooser.grid(row=3, column=0, sticky='ew', pady=(8, 0))
        ttk.Label(chooser, text='List:').pack(side='left', padx=(0, 6))
        self.choice = ttk.Combobox(chooser, state='readonly', width=70)
        self.choice.pack(side='left')
        self.choice.bind('<<ComboboxSelected>>', lambda event: self.load(self.choices[self.choice.current()]))
        self.busy_buttons.append(self.choice)
        self.sources = tk.StringVar()
        ttk.Label(frame, textvariable=self.sources, wraplength=820, justify='left', foreground='#444').grid(row=4, column=0, sticky='w', pady=(4, 6))

        self.tabs = ttk.Notebook(frame)
        self.tabs.grid(row=5, column=0, sticky='nsew')
        frame.rowconfigure(5, weight=1)

        move = ttk.Frame(self.tabs, padding=8)
        self.tabs.add(move, text=w['do_tab'])
        if kind == 'dbfix':
            columns = (('tick', w['do_tick'], 70), ('where', 'Where', 300), ('path', 'What it is', 360), ('rules', 'How it starts', 230), ('state', 'Done', 80))
        else:
            second = ('priority', 'Priority', 70) if kind == 'quarantine' else ('source', 'Clean copy from', 230)
            columns = (('tick', w['do_tick'], 55), second, ('path', 'File', 380), ('rules', 'Found by', 160), ('state', 'Done', 90))
        self.move_tree = self.tree(move, columns, self.toggle_move)
        row = ttk.Frame(move)
        row.pack(fill='x', pady=(6, 0))
        button(row, 'Tick all', lambda: self.set_moves(True))
        button(row, 'Untick all', lambda: self.set_moves(False))
        button(row, 'What was left out', self.show_skipped)
        self.move_count = tk.StringVar()
        ttk.Label(row, textvariable=self.move_count).pack(side='left', padx=6)
        row = ttk.Frame(move)
        row.pack(fill='x', pady=(6, 0))
        ttk.Label(row, text='How many at once:').pack(side='left', padx=(0, 6))
        self.limit = ttk.Combobox(row, state='readonly', width=6, values=('All', '10', '50', '100'))
        self.limit.current(0)
        self.limit.pack(side='left', padx=(0, 12))
        self.skip = tk.BooleanVar(value=False)
        ttk.Checkbutton(row, text=w['skip'], variable=self.skip, command=self.refresh).pack(side='left')
        row = ttk.Frame(move)
        row.pack(fill='x', pady=(6, 0))
        button(row, 'Check the list', self.check_move)
        self.move_button = button(row, w['do_button'], self.move)

        back = ttk.Frame(self.tabs, padding=8)
        self.tabs.add(back, text=w['undo_tab'])
        ttk.Label(back, wraplength=800, text=w['undo_intro']).pack(anchor='w', pady=(0, 6))
        self.back_tree = self.tree(back, (('tick', w['undo_tick'], 80), ('path', 'Entry' if kind == 'dbfix' else 'File', 500), ('moved', w['undo_when'], 170)), self.toggle_back)
        row = ttk.Frame(back)
        row.pack(fill='x', pady=(6, 0))
        button(row, 'Tick all', lambda: self.set_backs(True))
        button(row, 'Untick all', lambda: self.set_backs(False))
        self.back_count = tk.StringVar()
        ttk.Label(row, textvariable=self.back_count).pack(side='left', padx=6)
        row = ttk.Frame(back)
        row.pack(fill='x', pady=(6, 0))
        button(row, 'Check', self.check_back)
        self.back_button = button(row, w['undo_button'], self.put_back)

        if kind == 'quarantine':
            panel = ttk.Frame(self.tabs, padding=8)
            self.tabs.add(panel, text='Plugins and themes')
            ttk.Label(panel, wraplength=800, text='Choose one unverified plugin or theme from the latest scan. '
                      'Making a list changes nothing. Moving its files can disable features or break the site. '
                      'Check your backup and switch away from an active theme first.').pack(anchor='w', pady=(0, 6))
            row = ttk.Frame(panel)
            row.pack(side='bottom', fill='x', pady=(6, 0))
            button(row, 'Make a list for the selected item', self.make_component_list)
            button(row, 'Refresh', self.refresh_components)
            self.component_note = tk.StringVar()
            ttk.Label(row, textvariable=self.component_note).pack(side='left')
            self.components = ttk.Treeview(panel, columns=('path', 'state'), show='headings', selectmode='browse', height=7)
            self.components.heading('path', text='Unverified plugin or theme', anchor='w')
            self.components.heading('state', text='Review status', anchor='w')
            self.components.column('path', width=450)
            scroll = ttk.Scrollbar(panel, command=self.components.yview)
            self.components.configure(yscrollcommand=scroll.set)
            scroll.pack(side='right', fill='y')
            self.components.pack(fill='both', expand=True)
            self.refresh_components()
        if kind in ('quarantine', 'replace'):
            panel = self.saved_tab = ttk.Frame(self.tabs, padding=8)
            self.tabs.add(panel, text='Quarantined')
            ttk.Label(panel, wraplength=800, text='Saved quarantine lists for this site, newest first. The same folder can appear more than once. '
                      'Choose the date you want. Restoring brings back the original files, including any malware. '
                      'A trusted ZIP supplies replacement files instead.').pack(anchor='w', pady=(0, 6))
            row = ttk.Frame(panel)
            row.pack(side='bottom', fill='x', pady=(6, 0))
            if kind == 'quarantine':
                button(row, 'Select for restoration', self.select_restore)
            else:
                button(row, 'Check WordPress.org', self.make_quarantine_copy)
            button(row, 'Use trusted ZIP...', lambda: self.make_quarantine_copy(True))
            button(row, 'Refresh', self.refresh_quarantine)
            self.quarantine_note = tk.StringVar()
            ttk.Label(panel, textvariable=self.quarantine_note, wraplength=800).pack(side='bottom', anchor='w')
            self.removed = ttk.Treeview(panel, columns=('count', 'when'), selectmode='browse', height=7)
            for key, text, width in (('#0', 'Quarantined file or folder', 510), ('count', 'Files', 60), ('when', 'List created', 175)):
                self.removed.heading(key, text=text, anchor='w')
                self.removed.column(key, width=width, stretch=key == '#0')
            scroll = ttk.Scrollbar(panel, command=self.removed.yview)
            self.removed.configure(yscrollcommand=scroll.set)
            scroll.pack(side='right', fill='y')
            self.removed.pack(fill='both', expand=True)
            self.tabs.bind('<<NotebookTabChanged>>', self.refresh_saved_tab)
            self.refresh_quarantine()
        self.status = tk.StringVar(value='Make a list, or choose one you made before.')
        ttk.Label(frame, textvariable=self.status, font=('Segoe UI', 10, 'bold'), wraplength=820, justify='left').grid(row=6, column=0, sticky='w', pady=(8, 2))
        self.output = tk.Text(frame, height=9, wrap='word', font=('Consolas', 9), state='disabled')
        self.output.grid(row=7, column=0, sticky='nsew')
        row = ttk.Frame(frame)
        row.grid(row=8, column=0, sticky='e', pady=(8, 0))
        self.stop_button = ttk.Button(row, text='Stop', state='disabled', command=lambda: app.stop(w['stop']))
        self.stop_button.pack(side='left', padx=(0, 6))
        ttk.Button(row, text='Close', command=self.close).pack(side='left')
        top.protocol('WM_DELETE_WINDOW', self.close)
        self.fill_choices()
        if self.choices:
            self.load(self.choices[0])
        self.refresh()
        if getattr(self, 'quarantine_rows', None):
            self.tabs.select(self.saved_tab)
            self.status.set('Select a saved quarantine entry below. Making a new list is unnecessary for recovery.')

    def tree(self, parent, columns, toggle):
        """A list whose first column holds tick boxes. Pictures can only go in a list's own
        first column (#0), so the boxes live there and the other columns follow."""
        box = ttk.Frame(parent)
        box.pack(fill='both', expand=True)
        (_, tick_heading, tick_width), rest = columns[0], columns[1:]
        tree = ttk.Treeview(box, columns=[c[0] for c in rest], show='tree headings', height=10, selectmode='none')
        tree.heading('#0', text=tick_heading, anchor='w')
        tree.column('#0', width=tick_width, minwidth=tick_width, stretch=False, anchor='w')
        for name, heading, width in rest:
            tree.heading(name, text=heading, anchor='w')
            tree.column(name, width=width, stretch=name == 'path', anchor='w')
        scroll = ttk.Scrollbar(box, orient='vertical', command=tree.yview)
        tree.configure(yscrollcommand=scroll.set)
        tree.pack(side='left', fill='both', expand=True)
        scroll.pack(side='left', fill='y')
        tree.bind('<Button-1>', lambda event: tree.identify_region(event.x, event.y) in ('tree', 'cell') and toggle(tree.identify_row(event.y)))
        return tree

    def close(self):
        if self.app.process and self.app.view is self:
            messagebox.showinfo('WP Sentinel', 'A step is still running. Wait for it to finish, or press Stop first.', parent=self.top)
            return
        self.app.windows.pop(self.kind, None)
        self.top.destroy()

    def command(self, action, *more):
        return worker_command(action) + self.app.connection_args(self.s) + ['--root', self.s['root'], '--unattended', *more]

    # Lists ----------------------------------------------------------------------------------------
    def fill_choices(self):
        prefix = self.steps['prefix'] + '-'
        self.choices = sorted((p for p in self.lists.glob(prefix + '*') if remote.LIST_NAME.fullmatch(p.name) and (p / 'batch.json').is_file()), reverse=True) if self.lists.is_dir() else []
        labels = []
        for folder in self.choices:
            try:
                plan = (folder / 'plan.txt').read_text(encoding='utf-8', errors='replace')
                receipt = (folder / 'receipt.jsonl').read_text(encoding='utf-8', errors='replace') if (folder / 'receipt.jsonl').is_file() else ''
                labels.append(f'{stamp_text(folder.name)}: {len(remote.plan_entries(plan))} {"pieces of code" if self.kind == "dbfix" else "files"}, {len(remote.active_files(remote.receipt_events(receipt)))} {self.words["counted"]}')
            except OSError:
                labels.append(stamp_text(folder.name) + ': could not be read')
        self.choice.configure(values=labels)
        if self.folder in self.choices:
            self.choice.current(self.choices.index(self.folder))

    def load(self, folder):
        self.folder = folder
        self.back_chosen, self.back_seen = set(), set()
        self.fill_choices()
        self.refresh()

    def read(self):
        """The list's entries, receipt events and the text of its plan."""
        plan = (self.folder / 'plan.txt').read_text(encoding='utf-8', errors='replace')
        receipt = (self.folder / 'receipt.jsonl').read_text(encoding='utf-8', errors='replace') if (self.folder / 'receipt.jsonl').is_file() else ''
        return remote.plan_entries(plan), remote.receipt_events(receipt), plan

    def last_check(self, action, only=()):
        """The last check of this exact list, if nothing has changed since. The buttons that change the website depend on it."""
        try:
            last = json.loads((self.folder / 'last-check.json').read_text(encoding='utf-8'))
            _, _, plan_sha, receipt_sha = remote.batch_files(self.folder)
        except (OSError, ValueError):
            return None
        same = last.get('action') == action and last.get('plan_sha256') == plan_sha and last.get('receipt_sha256') == receipt_sha and last.get('only') == sorted(only)
        return last if same else None

    def refresh(self):
        """Redraw both lists and decide which buttons may be pressed."""
        running = bool(self.app.process)
        self.choice.configure(state='disabled' if running else 'readonly')
        for tree in (self.move_tree, self.back_tree):
            tree.delete(*tree.get_children())
        self.move_button.configure(state='disabled')
        self.back_button.configure(state='disabled')
        self.sources.set('')
        if not self.folder:
            self.move_count.set('')
            self.back_count.set('')
            return
        try:
            entries, events, plan = self.read()
        except OSError as error:
            self.status.set('This list could not be read: ' + str(error))
            return
        if self.kind == 'replace':
            # Where the clean copies come from is the thing to check before swapping anything.
            self.sources.set('Clean copies from: ' + '; '.join(remote.clean(source.split(': ', 1)[-1], 200) for source in remote.plan_sources(plan)) if entries else '')
        states = remote.file_states(events)
        pieces = self.pieces() if self.kind == 'dbfix' else {}
        for number, entry in enumerate(entries):
            if self.kind == 'dbfix':
                # One row per piece of code: where it is, what it is, and how it starts.
                piece = pieces.get(entry['path'], {})
                location = entry['path'].rsplit('#', 1)[0]
                what, _ = sentinel.describe_script(piece.get('label', entry['rules']))
                what = (what or remote.clean(entry['rules'], 80)) + (': uses tricks often used to hide malware' if piece.get('warn') else '')
                values = (self.where(location, pieces), what, remote.clean(piece.get('excerpt', ''), 200), states.get(location, ''))
            else:
                second = remote.clean(entry['priority'], 20) if self.kind == 'quarantine' else source_text(remote.clean(entry['source'], 80))
                rules = remote.clean(entry['rules'], 120).replace(',', ', ') + (' (missing: put back)' if entry['sha256'] == 'missing' else '')
                values = (second, remote.clean(entry['path']), rules, states.get(entry['path'], ''))
            self.move_tree.insert('', 'end', iid=str(number), image=self.boxes[entry['ticked']], tags=('ticked' if entry['ticked'] else 'unticked',), values=values)
        ticked = sum(entry['ticked'] for entry in entries)
        self.move_count.set(f'{ticked} of {len(entries)} ticked')
        moved = remote.active_files(events)
        paths = [event['path'] for event in moved]
        # Newly changed files start ticked; choices already made are kept.
        self.back_chosen = (self.back_chosen & set(paths)) | (set(paths) - self.back_seen)
        self.back_seen = set(paths)
        for number, event in enumerate(moved):
            chosen = event['path'] in self.back_chosen
            self.back_tree.insert('', 'end', iid=str(number), image=self.boxes[chosen], tags=('ticked' if chosen else 'unticked',),
                                  values=(self.where(event['path'], pieces) if self.kind == 'dbfix' else remote.clean(event['path']),
                                          remote.clean(event.get('utc', ''), 19).replace('T', ' ')))
        self.back_count.set(f'{len(self.back_chosen)} of {len(paths)} ticked')
        if running:
            return
        last = self.last_check(self.steps['apply'])
        if last and last.get('ready') and (not last.get('problem_count') or self.skip.get()):
            self.move_button.configure(state='normal')
        last = self.last_check(self.steps['undo'], self.only())
        if last and last.get('ready'):
            self.back_button.configure(state='normal')

    def pieces(self):
        """For a database list: what the host said about each piece of code, by the key on its plan line."""
        try:
            value = json.loads((self.folder / 'fragments.json').read_text(encoding='utf-8'))
            return value if isinstance(value, dict) else {}
        except (OSError, ValueError):
            return {}

    def where(self, location, pieces):
        """A database entry in plain words, such as: Elementor content of "Home" (page 40)."""
        context = next((piece.get('context') for piece in pieces.values() if isinstance(piece, dict) and piece.get('location') == location), None)
        return remote.clean(sentinel.describe_database_finding({'source': 'database', 'location': location, 'context': context}).get('where') or location)

    def only(self):
        """Files to undo, or none to mean every file the list has changed."""
        return [] if self.back_chosen == self.back_seen else sorted(self.back_chosen)

    def refresh_components(self):
        self.components.delete(*self.components.get_children())
        self.component_rows = {}
        try:
            report = remote.read_report(self.run_dir)
            remote.apply_reviews(report, remote.review_records_for(report, self.run_dir.parent))
            for finding in report['findings']:
                if finding.get('source') != 'software' or finding.get('rule') not in ('unverified-plugin', 'unverified-theme'):
                    continue
                state = ('Marked safe' if finding.get('review') else 'Incomplete scan' if not finding.get('sha256')
                         else 'Changed since review' if finding.get('review_changed') else 'Needs review')
                item = self.components.insert('', 'end', values=(remote.clean(finding['location']), state))
                self.component_rows[item] = finding
            count = len(self.component_rows)
            self.tabs.tab(2, text=f'Plugins and themes ({count})')
            self.component_note.set('' if count else 'No unverified plugins or themes in this scan.')
        except (OSError, ValueError, RuntimeError) as exc:
            self.component_note.set(remote.clean(str(exc), 70))

    def make_component_list(self):
        selected = self.components.selection()
        if not selected:
            self.component_note.set('Select one plugin or theme first.')
            return
        finding = self.component_rows[selected[0]]
        if finding.get('review'):
            self.component_note.set('Withdraw the safe review in Reviews first.')
        elif not finding.get('sha256'):
            self.component_note.set('Incomplete scan. Check the scan limitations first.')
        else:
            self.make_list(finding['location'])

    def refresh_saved_tab(self, event):
        if self.tabs.select() == str(self.saved_tab):
            self.refresh_quarantine()
        elif self.kind == 'quarantine' and self.tabs.index('current') == 2:
            self.refresh_components()

    def select_restore(self):
        selected = self.removed.selection()
        if not selected or selected[0] not in self.quarantine_rows:
            self.quarantine_note.set('Select a folder or file to restore first.')
            return
        name, group, target, path = self.quarantine_rows[selected[0]]
        folder = self.lists / name
        try:
            groups = remote.quarantined_groups(self.run_dir.parent, self.s['target'], self.s['root'])
            events = groups[(name, group)]['files']
            chosen = {e['path'] for e in events if path is None or e['path'] == path}
            if not chosen or not (folder / 'plan.txt').is_file():
                raise ValueError('The selected files or their plan are unavailable.')
            self.load(folder)
            self.back_chosen = chosen & self.back_seen
            self.refresh()
        except (KeyError, OSError, ValueError, TypeError):
            self.quarantine_note.set('Cannot load this saved list. Refresh and check the saved evidence.')
            return
        self.tabs.select(1)
        self.status.set(f'{len(self.back_chosen)} files selected from {stamp_text(name)}. Press Check to verify the stored originals on the host.')

    def refresh_quarantine(self):
        self.removed.delete(*self.removed.get_children())
        self.quarantine_rows = {}
        try:
            groups = remote.quarantined_groups(self.run_dir.parent, self.s['target'], self.s['root'])
            count = sum(len(row['files']) for row in groups.values())
            self.tabs.tab(self.saved_tab, text=f'Quarantined ({len(groups)})')
            for (name, group), row in groups.items():
                parent = self.removed.insert('', 'end', text=remote.clean(group), values=(len(row['files']), stamp_text(name)))
                self.quarantine_rows[parent] = (name, group, row['target'], None)
                if row['target']:
                    for event in row['files']:
                        child = self.removed.insert(parent, 'end', text=remote.clean(event['path'][len(group)+1:]))
                        self.quarantine_rows[child] = (name, group, row['target'], event['path'])
            self.quarantine_note.set('These entries come from all saved lists. Select a folder or expand it to choose one file.'
                                     if count else 'No files remain in quarantine according to the saved receipts for this site.')
        except (OSError, ValueError, TypeError) as exc:
            self.quarantine_note.set('Could not read quarantine receipts. ' + remote.clean(str(exc)))

    def make_quarantine_copy(self, use_zip=False):
        selected = self.removed.selection()
        if not selected or selected[0] not in self.quarantine_rows:
            self.quarantine_note.set('Select a file or folder first.')
            return
        name, group, target, path = self.quarantine_rows[selected[0]]
        options = ['--from-quarantine', name, group]
        if path:
            options += ['--quarantined-file', path]
        if use_zip:
            if not target:
                self.quarantine_note.set('A trusted ZIP can only be used for a plugin or theme folder.')
                return
            archive = filedialog.askopenfilename(parent=self.top, title='Choose a trusted ZIP for ' + group,
                                                 filetypes=[('ZIP archives', '*.zip')])
            if not archive:
                return
            if not messagebox.askyesno('WP Sentinel', f'Upload {Path(archive).name} to your hosting account to prepare a list for {group}?\n\n'
                    'Sentinel cannot verify the publisher. Use a trusted copy of the same release. No website files change during this step.',
                    parent=self.top, default='no'):
                return
            options += ['--trusted-zip', archive]
        window = self
        if self.kind == 'quarantine':
            window = self.app.windows.get('replace')
            if window is None:
                window = self.app.windows['replace'] = ListWindow(self.app, self.s, self.run_dir, 'replace')
            if window.run_dir != self.run_dir or window.s != self.s:
                self.quarantine_note.set('Close the other Clean Copies window and try again for this site.')
                return
            window.top.deiconify()
            window.top.lift()
        window.make_list(copy_options=options)

    def make_list(self, component=None, copy_options=()):
        def done(code):
            self.fill_choices()
            if code == 0 and self.choices:
                self.load(self.choices[0])
                self.tabs.select(0)
                entries = self.read()[0]
                left = self.skipped_rows()
                if copy_options and not entries and left:
                    self.status.set('No replacements prepared. ' + remote.clean(left[0][0], 240))
                    self.tabs.select(self.saved_tab)
                    return
                database = sum(reason.startswith('database') for reason, _ in left)
                note = (f' {len(left)} findings were left out' + (f', {database} of them in the database, which this cannot change' if database else '')
                        + ': see What was left out.') if left else ''
                first = 'Check where the clean copies come from and untick' if self.kind == 'replace' else 'Untick'
                if self.kind == 'dbfix':
                    self.status.set((f'List made: {len(entries)} pieces of code. Untick anything that is yours, such as your own analytics, then press Check the list.'
                                     if entries else 'No database findings can be fixed this way.') + (f' {len(left)} findings were left out: see What was left out.' if left else ''))
                    return
                self.status.set((f'List made: {len(entries)} files. {first} any you want to keep, then press Check the list.' if entries else
                                 'No files qualify for a list.') + note)
            else:
                self.status.set('The list was not made. See the messages below.')
        argv = self.command(self.steps['make'], '--run', str(self.run_dir))
        argv.extend(copy_options)
        if component:
            argv += ['--component', component]
        elif self.kind == 'quarantine':
            argv += ['--priority', self.priority.get()] + (['--include-critical'] if self.critical.get() else [])
        self.app.run(argv, 'Making a list. Nothing on the website changes' + (' (clean copies are downloaded on the server, which can take a minute)' if self.kind == 'replace' else ''),
                     done, view=self)

    def skipped_rows(self):
        """(reason, what) for each finding left out of the list."""
        try:
            lines = (self.folder / 'skipped.txt').read_text(encoding='utf-8', errors='replace').splitlines()
        except OSError:
            lines = []
        return [line.split('\t', 1) for line in lines if '\t' in line and not line.startswith('#')]

    def show_skipped(self):
        if not self.folder:
            return
        rows = self.skipped_rows()
        window = tk.Toplevel(self.top)
        window.title('Left out of this list')
        folder = self.folder
        bar = ttk.Frame(window, padding=8)
        bar.pack(fill='x')
        path_box = ttk.Entry(bar, state='readonly', width=80)
        path_box.configure(state='normal')
        path_box.insert(0, str(folder / 'skipped.txt'))
        path_box.configure(state='readonly')
        path_box.pack(side='left', fill='x', expand=True)
        ttk.Button(bar, text='Open list folder', command=lambda: os.startfile(folder) if os.name == 'nt'
                   else webbrowser.open(folder.as_uri())).pack(side='left', padx=6)
        text = tk.Text(window, width=110, height=24, wrap='word', font=('Consolas', 9))
        text.pack(fill='both', expand=True, padx=8, pady=8)
        text.insert('end', 'These findings are not in the list. They may still need dealing with.\n\n' if rows else 'Nothing was left out.\n')
        for reason, path in rows:
            text.insert('end', remote.clean(path) + '\n    ' + remote.clean(reason) + '\n')
        text.configure(state='disabled')

    # Applying the list ------------------------------------------------------------------------------
    def write_ticks(self, chosen):
        _, _, plan = self.read()
        (self.folder / 'plan.txt').write_bytes(remote.tick(plan, chosen).encode('utf-8'))
        self.status.set('List changed. Press Check the list before going ahead.')
        self.refresh()

    def toggle_move(self, item):
        if not item or self.app.process or not self.folder:
            return
        entries = self.read()[0]
        entry = entries[int(item)]
        self.write_ticks({e['path'] for e in entries if e['ticked'] != (e is entry)})

    def set_moves(self, ticked):
        if self.folder and not self.app.process:
            self.write_ticks({e['path'] for e in self.read()[0]} if ticked else set())

    def check_move(self):
        if not self.folder:
            return
        action = self.steps['apply']
        def done(code):
            last = self.last_check(action)
            if code != 0 or not last:
                self.status.set('The list could not be checked. See the messages below.')
            elif last.get('problem_count') and not self.skip.get():
                self.status.set(f'{last["problem_count"]} files have changed since the scan, which needs a look. Untick them, or tick "Leave files that have changed", then go ahead.')
            elif last.get('ready'):
                self.status.set(self.words['ready'].format(last['ready']))
            else:
                self.status.set(self.words['none_ready'])
        self.app.run(self.command(action, '--plan', str(self.folder)), 'Checking the list. Nothing on the website changes', done, view=self)

    def move(self):
        action = self.steps['apply']
        last = self.last_check(action)
        if not last:
            return
        limit = self.limit.get()
        count = min(last['ready'], int(limit)) if limit != 'All' else last['ready']
        if not messagebox.askyesno('WP Sentinel', self.words['confirm'].format(count), icon='warning', default='no', parent=self.top):
            return
        argv = self.command(action, '--plan', str(self.folder), '--apply', '--plan-sha256', last['plan_sha256'])
        argv += (['--limit', limit] if limit != 'All' else []) + (['--skip-problems'] if self.skip.get() else [])
        def done(code):
            self.fill_choices()
            text = self.output.get('1.0', 'end')
            if code == 0 and 'still to do' in text:
                self.status.set('Done for now. Check your site, then press Check the list and go ahead again for the next ones.')
            elif code == 0:
                self.status.set(self.words['done'])
            else:
                self.status.set('Some files were not changed. See the messages below.')
        self.app.run(argv, self.words['doing'], done, view=self)

    # Undoing --------------------------------------------------------------------------------------
    def toggle_back(self, item):
        if not item or self.app.process:
            return
        path = remote.active_files(self.read()[1])[int(item)]['path']
        self.back_chosen ^= {path}
        self.refresh()

    def set_backs(self, ticked):
        if self.folder and not self.app.process:
            self.back_chosen = set(self.back_seen) if ticked else set()
            self.refresh()

    def check_back(self):
        if not self.folder:
            return
        only = self.only()
        if not self.back_chosen:
            self.status.set('Tick the files first.')
            return
        if len(only) > remote.MAX_ONLY:
            self.status.set(f'Choose at most {remote.MAX_ONLY} files at a time, or tick them all.')
            return
        action = self.steps['undo']
        def done(code):
            last = self.last_check(action, only)
            if code != 0 or not last:
                self.status.set('Could not check. See the messages below.')
            elif last.get('ready'):
                self.status.set(self.words['undo_ready'].format(last['ready']))
            else:
                self.status.set('No files are ready. See the messages below.')
        argv = self.command(action, '--plan', str(self.folder), *[item for path in only for item in ('--only', path)])
        self.app.run(argv, 'Checking. Nothing on the website changes', done, view=self)

    def put_back(self):
        only = self.only()
        action = self.steps['undo']
        last = self.last_check(action, only)
        if not last or not messagebox.askyesno('WP Sentinel', self.words['undo_confirm'].format(last['ready']), icon='warning', default='no', parent=self.top):
            return
        argv = self.command(action, '--plan', str(self.folder), *[item for path in only for item in ('--only', path)], '--apply', '--plan-sha256', last['plan_sha256'])
        def done(code):
            self.fill_choices()
            self.status.set(self.words['undone'] if code == 0 else 'Some files were not changed back. See the messages below.')
        self.app.run(argv, self.words['undoing'], done, view=self)

class ScheduleWindow:
    def __init__(self, app, settings):
        self.app, self.settings = app, settings
        self.top = top = tk.Toplevel(app.root)
        top.title('Daily scan')
        top.transient(app.root)
        top.grab_set()
        frame = ttk.Frame(top, padding=14)
        frame.pack(fill='both', expand=True)
        ttk.Label(frame, text='Daily scan for ' + settings['target'], font=('Segoe UI', 11, 'bold')).grid(columnspan=3, sticky='w')
        ttk.Label(frame, text='Use the current scan options. Keep this computer on, signed in, and able to connect by SSH.').grid(row=1, columnspan=3, sticky='w')
        self.target = settings['target'] + ':' + settings['port']
        self.saved = SETTINGS.parent / '.wp-sentinel-schedules' / (desktop.task_name(self.target, settings['root']) + '.json')
        try:
            previous = json.loads(self.saved.read_text('utf-8'))
        except (OSError, ValueError):
            previous = {}
        self.clock = tk.StringVar(value=previous.get('time', '03:00'))
        self.alerts = tk.StringVar(value=previous.get('alerts', ''))
        for row, label, value in ((2, 'Local time (24-hour)', self.clock), (3, 'Alert settings (optional)', self.alerts)):
            ttk.Label(frame, text=label).grid(row=row, column=0, sticky='w', pady=4)
            ttk.Entry(frame, textvariable=value, width=44).grid(row=row, column=1, sticky='ew')
        ttk.Button(frame, text='Browse…', command=self.browse).grid(row=3, column=2)
        ttk.Button(frame, text='Create alert settings…', command=self.create_alerts).grid(row=4, column=1, sticky='w')
        ttk.Label(frame, wraplength=500, text='Alerts report new or changed findings and failed checks. Leave the file blank to save daily reports without notifications.').grid(row=5, columnspan=3, sticky='w', pady=6)
        buttons = ttk.Frame(frame)
        buttons.grid(row=6, columnspan=3, sticky='w')
        for label, command in [('Save daily schedule', self.enable), ('Remove schedule', self.remove), ('Close', self.close)]:
            ttk.Button(buttons, text=label, command=command).pack(side='left', padx=(0, 6))
        top.protocol('WM_DELETE_WINDOW', self.close)

    def close(self):
        self.app.windows.pop('schedule', None)
        self.top.destroy()

    def browse(self):
        path = filedialog.askopenfilename(parent=self.top, title='Choose alert settings', filetypes=[('Alert settings', '*.json')])
        if path:
            self.alerts.set(path)

    def create_alerts(self):
        parent = self.top
        config = {'format': 'sentinel-alerts-1'}
        email = messagebox.askyesnocancel('Create alert settings', 'Use email alerts? Choose No to use a webhook.', parent=parent)
        if email is None:
            return
        if email:
            fields = {}
            for key, prompt in [('smtp_host', 'Outgoing mail (SMTP) server'), ('from', 'Sender email address'),
                                ('to', 'Recipient email address'), ('username', 'SMTP username (blank if unused)')]:
                value = simpledialog.askstring('Email alerts', prompt, parent=parent)
                if value is None:
                    return
                fields[key] = value.strip()
            fields['to'] = [fields['to']] if fields['to'] else []
            if fields['username']:
                password = simpledialog.askstring('Email alerts', 'SMTP password or app password', show='*', parent=parent)
                if password is None:
                    return
                fields['password'] = password
            port = simpledialog.askinteger('Email alerts', 'SMTP port (587 for STARTTLS, 465 for TLS)', initialvalue=587,
                                           minvalue=1, maxvalue=65535, parent=parent)
            if port is None:
                return
            fields.update(port=port, security='ssl' if port == 465 else 'starttls')
            config['email'] = fields
        else:
            url = simpledialog.askstring('Webhook alerts', 'HTTPS webhook address', show='*', parent=parent)
            if not url:
                return
            config['webhook'] = {'url': url.strip()}
        path = filedialog.asksaveasfilename(title='Save private alert settings', parent=parent,
                                            defaultextension='.json', filetypes=[('Alert settings', '*.json')])
        if path:
            try:
                remote.load_module('monitoring').validate_config(config)
                desktop.save_json(path, config)
                self.alerts.set(path)
            except (OSError, ValueError) as error:
                messagebox.showerror('Alert settings', str(error), parent=parent)

    def enable(self):
        argv = self.app.scan_arguments(self.settings)
        if not argv:
            return
        try:
            if self.alerts.get().strip():
                path = Path(self.alerts.get().strip()).resolve()
                remote.load_module('monitoring').load_config(path)
                argv += ['--alert-config', str(path)]
            self.saved.parent.mkdir(mode=0o700, exist_ok=True)
            desktop.daily_schedule(self.target, self.settings['root'], self.clock.get().strip(), argv)
            try:
                desktop.save_json(self.saved, dict(time=self.clock.get().strip(), alerts=self.alerts.get().strip()))
            except OSError as error:
                messagebox.showwarning('Daily scan', 'The task is scheduled, but its form settings could not be saved: ' + str(error), parent=self.top)
            self.app.status.set('Daily scan scheduled for ' + self.clock.get() + ' local time.')
            self.close()
        except (ValueError, OSError, subprocess.SubprocessError) as error:
            messagebox.showerror('Daily scan', str(error), parent=self.top)

    def remove(self):
        if not messagebox.askyesno('Remove daily scan', 'Remove the daily scan for this site?', parent=self.top):
            return
        try:
            desktop.daily_schedule(self.target, self.settings['root'], None)
            self.saved.unlink(missing_ok=True)
            self.app.status.set('Daily schedule removed.')
            self.close()
        except (ValueError, OSError, subprocess.SubprocessError) as error:
            messagebox.showerror('Daily scan', str(error), parent=self.top)


REVIEW_FILTERS = ('All findings', 'JPEG images', 'ZIPs in uploads', 'Error logs')


def review_matches(finding, group, query, where):
    path = str(finding.get('location', '')).casefold()
    if group != REVIEW_FILTERS[0]:
        if finding.get('source') != 'file':
            return False
        if group == 'JPEG images' and not path.endswith(('.jpg', '.jpeg')):
            return False
        if group == 'ZIPs in uploads' and not (path.startswith('wp-content/uploads/') and path.endswith('.zip')):
            return False
        if group == 'Error logs' and not re.fullmatch(r'(?:php[-_.]?)?error[-_.]?log(?:\.\d+)?(?:\.gz)?', path.split('/')[-1]):
            return False
    return query.strip().casefold() in ' '.join((path, str(where), str(finding.get('rule', '')))).casefold()


class ReviewWindow:
    """Mark findings in the latest scan that you checked and found harmless, or withdraw that.
    Reviews are kept on this computer and cover each file exactly as scanned. See documentation/APP.txt."""
    def __init__(self, app, run_dir, settings=None):
        self.settings = settings
        self.preview_busy = False
        self.preview_generation = 0
        self.app, self.run_dir = app, run_dir
        self.top = top = tk.Toplevel(app.root)
        top.title('WP Sentinel: reviews')
        top.minsize(860, 520)
        ttk.Style(top).configure('Treeview', rowheight=24, font=('Segoe UI', 10))
        frame = ttk.Frame(top, padding=12)
        frame.pack(fill='both', expand=True)
        ttk.Label(frame, wraplength=820, justify='left', text='Mark a finding as reviewed once you have checked it and know it is harmless, such as a '
                  'security file your host added. It is then counted apart in the report and left out of Quarantine and Clean copies lists. '
                  'A review covers the file exactly as it is in this scan: if the file changes, it counts as a finding again. '
                  'Reviews are kept on this computer.').pack(anchor='w', pady=(0, 4))
        ttk.Label(frame, text='Latest scan, ' + stamp_text(run_dir.name) + '. Ctrl-click individual findings or Shift-click a range. Check the contents before marking a group.', foreground='#666').pack(anchor='w', pady=(0, 6))
        self.manage = remote.load_module('manage')
        filters = ttk.Frame(frame)
        filters.pack(fill='x', pady=(0, 6))
        self.group = ttk.Combobox(filters, values=REVIEW_FILTERS, state='readonly', width=18)
        self.group.current(0)
        self.group.pack(side='left')
        self.group.bind('<<ComboboxSelected>>', lambda event: self.filter_rows())
        ttk.Label(filters, text='Search path or rule').pack(side='left', padx=6)
        self.query = tk.StringVar()
        ttk.Entry(filters, textvariable=self.query, width=20).pack(side='left', fill='x', expand=True)
        self.query.trace_add('write', lambda *_: self.filter_rows())
        ttk.Button(filters, text='Select unreviewed', command=lambda: self.select_visible(False)).pack(side='left', padx=6)
        ttk.Button(filters, text='Select reviewed', command=lambda: self.select_visible(True)).pack(side='left')
        ttk.Button(filters, text='Clear selection', command=lambda: self.tree.selection_set(())).pack(side='left', padx=(6, 0))
        box = ttk.Frame(frame)
        box.pack(fill='both', expand=True)
        columns = (('number', '#', 40), ('priority', 'Priority', 70), ('path', 'Where', 360), ('rule', 'Found by', 170), ('status', 'Review', 240))
        self.tree = ttk.Treeview(box, columns=[c[0] for c in columns], show='headings', height=12, selectmode='extended')
        for name, heading, width in columns:
            self.tree.heading(name, text=heading, anchor='w')
            self.tree.column(name, width=width, stretch=name in ('path', 'status'), anchor='w')
        scroll = ttk.Scrollbar(box, orient='vertical', command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.pack(side='left', fill='both', expand=True)
        scroll.pack(side='left', fill='y')
        self.tree.bind('<<TreeviewSelect>>', lambda event: self.refresh_buttons())
        row = ttk.Frame(frame)
        row.pack(fill='x', pady=(8, 0))
        self.busy_buttons = []
        self.mark_button = ttk.Button(row, text='Mark as reviewed…', command=self.mark)
        self.withdraw_button = ttk.Button(row, text='Withdraw review', command=self.withdraw)
        for b in (self.mark_button, self.withdraw_button):
            b.pack(side='left', padx=(0, 6))
        ttk.Button(row, text='Open the report', command=lambda: app.open_page('report.html')).pack(side='left', padx=(0, 6))
        ttk.Button(row, text='Close', command=self.close).pack(side='right')
        listrow = ttk.Frame(frame)
        listrow.pack(fill='x', pady=(6, 0))
        ttk.Button(listrow, text='Export review list…', command=self.export_list).pack(side='left')
        ttk.Button(listrow, text='Import review list…', command=self.import_list).pack(side='left', padx=6)
        self.preview_button = ttk.Button(listrow, text='Preview file via SSH', command=self.preview)
        self.preview_button.pack(side='left', padx=6)
        self.show_info = tk.BooleanVar(value=False)
        ttk.Checkbutton(row, text='Show info findings', variable=self.show_info, command=self.filter_rows).pack(side='left', padx=(12, 0))
        self.count = ttk.Label(listrow)
        self.count.pack(side='right')
        self.status = tk.StringVar()
        ttk.Label(frame, textvariable=self.status, font=('Segoe UI', 10, 'bold'), wraplength=820, justify='left').pack(anchor='w', pady=(8, 0))
        # What the chosen finding is, in plain words, to help decide before marking it.
        detail_row = ttk.Frame(frame)
        detail_row.pack(fill='x', pady=(6, 0))
        self.detail = tk.Text(detail_row, height=11, wrap='word', font=('Segoe UI', 10), state='disabled', relief='flat', background=top.cget('background'))
        detail_scroll = ttk.Scrollbar(detail_row, command=self.detail.yview)
        detail_scroll.pack(side='right', fill='y')
        self.detail.configure(yscrollcommand=detail_scroll.set)
        self.detail.pack(fill='x', expand=True)
        self.detail.tag_configure('code', font=('Consolas', 10))
        self.detail.tag_configure('head', font=('Segoe UI', 10, 'bold'))
        self.detail.tag_configure('warn', foreground='#9a5b00')
        top.protocol('WM_DELETE_WINDOW', self.close)
        self.refresh()

    def close(self):
        self.app.windows.pop('reviews', None)
        self.top.destroy()

    def findings(self):
        """(number, finding) for each finding in the scan, with its review state applied."""
        report = remote.read_report(self.run_dir)
        self.site_root = report.get('site_root')
        remote.apply_reviews(report, remote.review_records_for(report, self.run_dir.parent))
        return [(number, finding) for number, finding in enumerate(report['findings'], 1) if isinstance(finding, dict)]

    def refresh(self):
        self.rows = {}
        try:
            self.rows = dict(self.findings())
        except (OSError, RuntimeError) as error:
            self.status.set('The scan could not be read: ' + str(error))
        self.filter_rows()

    def filter_rows(self):
        self.tree.delete(*self.tree.get_children())
        group, query = self.group.get(), self.query.get()
        for number, finding in self.rows.items():
            if finding.get('severity') == 'info' and not self.show_info.get():
                continue
            where = sentinel.describe_database_finding(finding).get('where') or finding.get('location', '')
            if not review_matches(finding, group, query, where):
                continue
            if finding.get('review'):
                state = 'Reviewed: ' + remote.clean(finding['review'].get('note', ''), 120)
            elif finding.get('review_changed'):
                state = 'Changed since your review: look again'
            elif not self.manage.reviewable(finding):
                state = 'Cannot be reviewed (no content fingerprint)'
            else:
                state = 'Not reviewed'
            self.tree.insert('', 'end', iid=str(number), values=(number, remote.clean(finding.get('severity', ''), 20), remote.clean(where),
                                                                  remote.clean(finding.get('rule', ''), 80), state))
        self.refresh_buttons()

    def select_visible(self, reviewed):
        chosen = []
        for item in self.tree.get_children():
            finding = self.rows[int(item)]
            if self.manage.reviewable(finding) and bool(finding.get('review')) == reviewed:
                chosen.append(item)
        self.tree.selection_set(chosen)
        self.status.set('' if chosen else 'No matching findings are available for this action.')
        if chosen:
            self.tree.focus(chosen[0])
            self.tree.see(chosen[0])

    def selected(self, reviewed):
        return [(int(i), self.rows[int(i)]) for i in self.tree.selection()
                if self.manage.reviewable(self.rows[int(i)]) and bool(self.rows[int(i)].get('review')) == reviewed]

    def refresh_buttons(self):
        self.preview_generation += 1
        chosen = self.tree.selection()
        self.update_preview_button()
        pending, reviewed = len(self.selected(False)), len(self.selected(True))
        unavailable = len(chosen) - pending - reviewed
        self.count.configure(text=f'{len(chosen)} selected of {len(self.tree.get_children())} shown'
                             + (f'  ·  {unavailable} without a fingerprint' if unavailable else ''))
        self.mark_button.configure(state='normal' if pending else 'disabled',
                                   text=f'Mark {pending} as reviewed…' if pending > 1 else 'Mark as reviewed…')
        self.withdraw_button.configure(state='normal' if reviewed else 'disabled',
                                       text=f'Withdraw {reviewed} reviews…' if reviewed > 1 else 'Withdraw review')
        focus = self.tree.focus()
        self.show_detail(self.rows[int(focus if focus in chosen else chosen[0])] if chosen else None)

    def update_preview_button(self):
        chosen = self.tree.selection()
        enabled = self.settings and len(chosen) == 1 and remote.previewable(self.rows[int(chosen[0])])
        self.preview_button.configure(state='normal' if enabled and not self.preview_busy else 'disabled',
                                      text='Reading file…' if self.preview_busy else 'Preview file via SSH')

    def preview(self):
        chosen = self.tree.selection()
        if self.preview_busy or len(chosen) != 1 or not self.settings:
            return
        number = int(chosen[0])
        finding = self.rows[number]
        if not remote.previewable(finding):
            return
        self.preview_busy = True
        self.update_preview_button()
        generation = self.preview_generation
        result = queue.Queue()

        def read():
            try:
                result.put((True, remote.file_preview(self.run_dir, self.settings, number, finding['sha256'])))
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, KeyError, TypeError) as error:
                result.put((False, remote.clean(error, 350)))

        def display():
            try:
                ok, text = result.get_nowait()
            except queue.Empty:
                self.top.after(100, display)
                return
            self.preview_busy = False
            self.update_preview_button()
            if self.preview_generation != generation or self.tree.selection() != chosen:
                return
            self.show_detail(finding)
            self.detail.configure(state='normal')
            self.detail.insert('end', 'File preview · matches the scan · keep log contents private\n' if ok else 'Preview unavailable\n', 'head')
            self.detail.insert('end', text, 'code' if ok else 'warn')
            self.detail.configure(state='disabled')
            self.detail.see('end')

        threading.Thread(target=read, daemon=True).start()
        self.top.after(100, display)

    def show_detail(self, finding):
        """The chosen finding explained: why it was flagged, where it is and, for scripts, what they are."""
        self.detail.configure(state='normal')
        self.detail.delete('1.0', 'end')
        if finding:
            plain = sentinel.describe_database_finding(finding)
            self.detail.insert('end', remote.clean(plain.get('where') or finding.get('location', '')) + '\n', 'head')
            self.detail.insert('end', remote.clean(finding.get('reason', ''), 400) + '\n')
            for item in plain.get('scripts', []):
                self.detail.insert('end', '  •  ' + remote.clean(item, 200) + '\n')
            if plain.get('verdict'):
                self.detail.insert('end', plain['verdict'] + '\n', 'warn' if plain.get('warn') else '')
        self.detail.configure(state='disabled')

    def export_list(self):
        path = filedialog.asksaveasfilename(parent=self.top, title='Export editable review list', defaultextension='.json')
        if path:
            try:
                desktop.save_json(path, remote.review_list(self.run_dir))
                self.status.set('List exported. Set checked entries to benign with a note, then import the file.')
            except (OSError, ValueError, RuntimeError) as error:
                messagebox.showerror('Export review list', str(error), parent=self.top)

    def import_list(self):
        path = filedialog.askopenfilename(parent=self.top, title='Choose review list')
        if not path:
            return
        try:
            file = Path(path)
            if file.stat().st_size > 32 * 1024 * 1024:
                raise ValueError('Review lists must be smaller than 32 MiB.')
            changes, skipped = remote.review_list_changes(self.run_dir, json.loads(file.read_text('utf-8-sig')))
            self.status.set(f'{len(changes)} new decisions. Skipped {skipped} missing or changed findings.')
            if not changes or not messagebox.askyesno('Import reviews', self.status.get() + '\nApply these decisions?', parent=self.top):
                return
            folder = self.run_dir.parent / 'review-notes'
            folder.mkdir(mode=0o700, exist_ok=True)
            desktop.save_json(folder / (os.urandom(16).hex() + '.json'), dict(format='sentinel-review-batch-1', records=changes))
            self.status.set(f'Applied {len(changes)} reviews. Skipped {skipped} missing or changed findings.')
            self.refresh()
        except (OSError, ValueError, RuntimeError) as error:
            messagebox.showerror('Import review list', str(error), parent=self.top)

    def record(self, number, finding, decision, note):
        args = argparse.Namespace(run=self.run_dir, finding=number, sha256=finding['sha256'], note=note, decision=decision)
        try:
            # Its printed summary is not needed here.
            with contextlib.redirect_stdout(io.StringIO()):
                remote.record_review(args)
        except (OSError, ValueError, RuntimeError) as error:
            messagebox.showwarning('WP Sentinel', 'Nothing was recorded: ' + str(error), parent=self.top)
            return False
        return True

    def save_selected(self, rows, decision, note):
        if len(rows) == 1:
            return self.record(*rows[0], decision, note)
        try:
            # Recheck the seal and each fingerprint once, before saving the whole selection.
            entries = {}
            for number, finding in rows:
                key = self.manage.finding_key(finding)
                entries[key] = dict(source=key[0], location=key[1], rule=key[2],
                                    sha256=finding['sha256'], decision=decision, note=note)
            value = dict(format='sentinel-review-list-1', site=self.run_dir.parent.name,
                         site_root=self.site_root, entries=list(entries.values()))
            changes, skipped = remote.review_list_changes(self.run_dir, value)
            if skipped or len(changes) != len(entries):
                raise ValueError('The findings or their reviews changed. Reopen Reviews and select them again.')
            folder = self.run_dir.parent / 'review-notes'
            folder.mkdir(mode=0o700, exist_ok=True)
            desktop.save_json(folder / (os.urandom(16).hex() + '.json'), dict(format='sentinel-review-batch-1', records=changes))
        except (OSError, ValueError, RuntimeError) as error:
            messagebox.showwarning('WP Sentinel', 'Nothing was recorded: ' + str(error), parent=self.top)
            return False
        return True

    def mark(self):
        rows = self.selected(False)
        if not rows:
            return
        summary = remote.clean(rows[0][1]['location']) if len(rows) == 1 else (
            f'Mark {len(rows)} findings as reviewed with the same note?\n'
            + '\n'.join(remote.clean(f.get('location', ''), 90) for _, f in rows[:5])
            + (f'\n…and {len(rows) - 5} more' if len(rows) > 5 else '')
            + '\n\nOnly continue if you checked each one. A file extension alone cannot establish safety.')
        note = simpledialog.askstring('Mark as reviewed', summary + '\n\nWhat did you check, and why is it harmless?', parent=self.top)
        if note is None:
            return
        if not note.strip():
            messagebox.showinfo('WP Sentinel', 'A short note is needed, so you know later why it was marked.', parent=self.top)
            return
        if self.save_selected(rows, 'benign', note):
            self.status.set(f'Marked {len(rows)} as reviewed. Open the report to see the updated counts.')
            self.refresh()

    def withdraw(self):
        rows = self.selected(True)
        if not rows:
            return
        if len(rows) > 1 and not messagebox.askyesno('Withdraw reviews', f'Withdraw {len(rows)} reviews? These findings will count again.', parent=self.top, default='no'):
            return
        if self.save_selected(rows, 'withdraw', 'Review withdrawn'):
            self.status.set('Review withdrawn.' if len(rows) == 1 else f'Withdrew {len(rows)} reviews. The findings count again.')
            self.refresh()

def main():
    root = tk.Tk()
    app = App(root)
    if remote.elevated():
        app.status.set('Running as administrator: reports may open as blank pages. Use a normal PowerShell window.')
        root.withdraw()
        keep = messagebox.askyesno('WP Sentinel', 'This window was started as administrator.\n\n'
                                   'Scans made from here can only be opened from administrator windows, so your reports '
                                   'would show as blank pages in your browser.\n\n'
                                   'Close this, open PowerShell normally (not "Run as administrator"), and start WP Sentinel again.\n\n'
                                   'Carry on anyway?', default='no', icon='warning')
        if not keep:
            root.destroy()
            return
        root.deiconify()
    root.mainloop()

if __name__ == '__main__':
    main()
