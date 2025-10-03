# -*- coding: utf-8 -*-
# string_finder_ext_fixed.py
# Jython 2.7 Burp extension (fixed ActionListener usage) - StringFinder

from java.awt import BorderLayout, Dimension
from javax.swing import JPanel, JScrollPane, JTextArea, JButton, SwingUtilities, JLabel, JMenuItem, AbstractAction
import re
from burp import IBurpExtender, IContextMenuFactory, ITab
from threading import Thread

class BurpExtender(IBurpExtender, IContextMenuFactory, ITab):
    def registerExtenderCallbacks(self, callbacks):
        self._callbacks = callbacks
        self._helpers = callbacks.getHelpers()
        callbacks.setExtensionName("StringFinder")
        self._stdout = callbacks.getStdout()
        self._stderr = callbacks.getStderr()

        # Pattern: +{num:"hex16",num:"hex16",...}
        self.pattern = re.compile(r'\+\{\d+:"[0-9a-fA-F]{16}"(?:,\d+:"[0-9a-fA-F]{16}")*\}')

        # Build UI
        self._panel = JPanel(BorderLayout())

        header = JPanel()
        header.setLayout(BorderLayout())
        header_label = JLabel("StringFinder — results (right-click host in Target -> 'Scan host with StringFinder')")
        header.add(header_label, BorderLayout.WEST)

        # Clear button action via AbstractAction subclass
        class ClearAction(AbstractAction):
            def actionPerformed(inner_self, event):
                try:
                    self._results_area.setText("")
                except Exception:
                    pass

        btn_clear = JButton(ClearAction("Clear"))
        header.add(btn_clear, BorderLayout.EAST)
        self._panel.add(header, BorderLayout.NORTH)

        self._results_area = JTextArea()
        self._results_area.setEditable(False)
        self._results_area.setLineWrap(True)
        self._results_area.setWrapStyleWord(True)
        scroll = JScrollPane(self._results_area)
        scroll.setPreferredSize(Dimension(900, 520))
        self._panel.add(scroll, BorderLayout.CENTER)

        # Register UI tab and context menu factory
        callbacks.addSuiteTab(self)
        callbacks.registerContextMenuFactory(self)

        self._append_text("[StringFinder] Extension loaded. Right-click a host in Target -> Site map and choose 'Scan host with StringFinder'.\n")
        return

    # ITab
    def getTabCaption(self):
        return "StringFinder"

    def getUiComponent(self):
        return self._panel

    # IContextMenuFactory
    def createMenuItems(self, invocation):
        try:
            # Because we need to call back into _handle_invocation with the invocation object,
            # create an AbstractAction that captures the invocation in its closure.
            ext = self
            class ScanHostAction(AbstractAction):
                def __init__(self, name, inv):
                    AbstractAction.__init__(self, name)
                    self.inv = inv
                def actionPerformed(inner_self, event):
                    try:
                        ext._handle_invocation(inner_self.inv)
                    except Exception as e:
                        ext._append_text("[StringFinder][ERROR] Exception in menu action: %s\n" % str(e))

            menu_item = JMenuItem(ScanHostAction("Scan host with StringFinder", invocation))
            return [menu_item]
        except Exception as e:
            self._append_text("[StringFinder][ERROR] createMenuItems: %s\n" % str(e))
            return []

    def _handle_invocation(self, invocation):
        sel = None
        try:
            sel = invocation.getSelectedMessages()
        except:
            pass

        host = None
        port = None
        use_https = False

        if sel and len(sel) > 0 and sel[0] is not None:
            try:
                msg = sel[0]
                svc = msg.getHttpService()
                host = svc.getHost()
                port = svc.getPort()
                use_https = (svc.getProtocol() == "https")
            except:
                host = None

        if not host:
            try:
                entries = invocation.getSelectedEntries()
                if entries and len(entries) > 0:
                    svc = entries[0].getHttpService()
                    host = svc.getHost()
                    port = svc.getPort()
                    use_https = (svc.getProtocol() == "https")
            except:
                pass

        if not host:
            self._append_text("[StringFinder] Could not determine host from selection.\n")
            return

        self._append_text("[StringFinder] Scanning host: %s (port %s, https=%s)\n" % (host, str(port), str(use_https)))
        t = Thread(target=self._scan_host, args=(host,))
        t.setDaemon(True)
        t.start()

    def _scan_host(self, host):
        try:
            site_map = self._callbacks.getSiteMap(None)
            found_count = 0
            total_checked = 0

            for entry in site_map:
                try:
                    svc = entry.getHttpService()
                    entry_host = svc.getHost()
                    if entry_host.lower() != host.lower():
                        continue

                    total_checked += 1
                    response = entry.getResponse()
                    if response is None:
                        continue
                    resp_str = self._helpers.bytesToString(response)
                    for m in self.pattern.finditer(resp_str):
                        matched_text = m.group(0)
                        # Get URL: try analyzing the request/entry
                        try:
                            # analyzeRequest expects a request (bytes) or IRequestResponse; pass entry
                            analyzed = self._helpers.analyzeRequest(entry)
                            url = analyzed.getUrl()
                        except:
                            # fallback: build a string with host + path if possible
                            try:
                                url = "%s://%s:%s" % ("https" if svc.getProtocol()=="https" else "http", svc.getHost(), svc.getPort())
                            except:
                                url = "(unable to determine URL)"
                        found_count += 1
                        self._append_text("[FOUND] Host: %s | URL: %s\nMatched: %s\n\n" % (host, url, matched_text))
                except Exception as e:
                    self._append_text("[StringFinder][WARN] error scanning an entry: %s\n" % str(e))

            if found_count == 0:
                self._append_text("[StringFinder] Scan complete for host %s. No matches found (checked %d responses).\n" % (host, total_checked))
            else:
                self._append_text("[StringFinder] Scan complete for host %s. %d matches found (checked %d responses).\n" % (host, found_count, total_checked))
        except Exception as e:
            self._append_text("[StringFinder][ERROR] Exception while scanning host %s: %s\n" % (host, str(e)))

    def _append_text(self, text):
        def do():
            try:
                cur = self._results_area.getText()
                self._results_area.setText(cur + text)
                self._results_area.setCaretPosition(len(self._results_area.getText()))
            except Exception:
                try:
                    self._stdout.println("[StringFinder] " + text)
                except:
                    pass
        try:
            SwingUtilities.invokeLater(do)
        except:
            # fallback immediate
            do()
