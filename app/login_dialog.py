# kin1 visuals — login window (PyQt6)
# Использование:
#   from login_dialog import LoginDialog
#   dlg = LoginDialog()
#   if dlg.exec() == QDialog.DialogCode.Accepted and dlg.account:
#       account = dlg.account   # {'key','name','role'}
#   else:
#       sys.exit(0)

from PyQt6.QtCore import Qt, QTimer
from PyQt6.QtGui import QColor, QPainter, QPen, QFont, QFontMetrics
from PyQt6.QtWidgets import (QDialog, QWidget, QFrame, QLabel, QLineEdit, QPushButton,
                             QVBoxLayout, QHBoxLayout, QGraphicsDropShadowEffect)
import auth

K_BG      = "#0b0d12"
K_PANEL   = "#10131a"
K_CARD    = "#131720"
K_BORDER  = "#1e2432"
K_LINE    = "#1a1f2c"
K_TEXT    = "#e9ecf5"
K_DIM     = "#6b7385"
K_ACCENT  = "#6c8cff"
K_DANGER  = "#ff5d5d"


class LoginDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.account = None
        self.setWindowTitle("kin1 — sign in")
        self.setFixedSize(420, 480)
        self.setWindowFlags(Qt.WindowType.FramelessWindowHint | Qt.WindowType.Dialog)
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)
        self._drag = None
        self._build_ui()

    def _build_ui(self):
        self.root = QFrame(self)
        self.root.setObjectName("loginRoot")
        self.root.setStyleSheet(f"""
            QFrame#loginRoot {{
                background-color: {K_BG};
                border: 1px solid {K_BORDER};
                border-radius: 16px;
            }}
            QLineEdit {{
                background: #151a25;
                border: 1px solid #252d3d;
                border-radius: 8px;
                color: {K_TEXT};
                padding: 9px 12px;
                font-family: Consolas;
                font-size: 10pt;
                selection-background-color: {K_ACCENT};
            }}
            QLineEdit:focus {{ border: 1px solid {K_ACCENT}; }}
            QPushButton#primary {{
                background: {K_ACCENT};
                border: none;
                border-radius: 8px;
                color: #ffffff;
                padding: 10px;
                font-family: Consolas;
                font-size: 10pt;
                font-weight: bold;
                letter-spacing: 1px;
            }}
            QPushButton#primary:hover {{ background: #7d99ff; }}
            QPushButton#primary:disabled {{ background: #2b3347; color: {K_DIM}; }}
            QPushButton#ghost {{
                background: transparent;
                border: 1px solid {K_BORDER};
                border-radius: 8px;
                color: {K_DIM};
                padding: 7px;
                font-family: Consolas;
                font-size: 9pt;
            }}
            QPushButton#ghost:hover {{ color: {K_TEXT}; border-color: {K_ACCENT}; }}
        """)
        self.root.setGeometry(0, 0, 420, 480)

        v = QVBoxLayout(self.root)
        v.setContentsMargins(28, 26, 28, 22)
        v.setSpacing(6)

        # header
        hdr = QHBoxLayout()
        mark = QLabel("◆")
        mark.setFixedSize(34, 34)
        mark.setAlignment(Qt.AlignmentFlag.AlignCenter)
        mark.setStyleSheet(f"background:{K_CARD}; border:1px solid {K_BORDER}; "
                           f"border-radius:9px; color:{K_ACCENT}; "
                           "font-family:Consolas; font-size:14pt;")
        hdr.addWidget(mark)
        ht = QVBoxLayout()
        ht.setSpacing(0)
        t1 = QLabel("KIN1")
        t1.setStyleSheet(f"font-family:Consolas; font-size:13pt; font-weight:bold; "
                         f"color:{K_TEXT}; letter-spacing:2px;")
        t2 = QLabel("SIGN IN TO CONTINUE")
        t2.setStyleSheet(f"font-family:Consolas; font-size:7pt; color:{K_DIM}; "
                         "letter-spacing:2px;")
        ht.addWidget(t1)
        ht.addWidget(t2)
        hdr.addLayout(ht)
        hdr.addStretch(1)
        closeb = QPushButton("✕")
        closeb.setFixedSize(28, 28)
        closeb.setCursor(Qt.CursorShape.PointingHandCursor)
        closeb.setStyleSheet(f"background:transparent; border:none; color:{K_DIM}; "
                             "font-family:Consolas; font-size:11pt;")
        closeb.clicked.connect(self.reject)
        hdr.addWidget(closeb)
        v.addLayout(hdr)
        v.addSpacing(18)

        # username
        v.addWidget(self._label("USERNAME"))
        self.user = QLineEdit()
        self.user.setPlaceholderText("kin1 / FUOFT")
        self.user.returnPressed.connect(lambda: self.pw.setFocus())
        v.addWidget(self.user)
        v.addSpacing(10)

        # password
        v.addWidget(self._label("PASSWORD"))
        self.pw = QLineEdit()
        self.pw.setEchoMode(QLineEdit.EchoMode.Password)
        self.pw.setPlaceholderText("••••••••")
        self.pw.returnPressed.connect(self.do_login)
        v.addWidget(self.pw)
        v.addSpacing(4)

        # message
        self.msg = QLabel("")
        self.msg.setStyleSheet(f"color:{K_DANGER}; font-family:Consolas; font-size:8pt; "
                               "font-weight:bold; letter-spacing:0.5px;")
        self.msg.setFixedHeight(18)
        v.addWidget(self.msg)

        v.addStretch(1)

        # primary button
        self.btn = QPushButton("SIGN IN")
        self.btn.setObjectName("primary")
        self.btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn.setFixedHeight(42)
        self.btn.clicked.connect(self.do_login)
        v.addWidget(self.btn)

        v.addSpacing(8)
        hint = QLabel("owner / admin accounts are provisioned locally")
        hint.setAlignment(Qt.AlignmentFlag.AlignCenter)
        hint.setStyleSheet(f"color:#3f4657; font-family:Consolas; font-size:7pt; "
                           "letter-spacing:1px;")
        v.addWidget(hint)

        self.user.setFocus()

    def _label(self, text):
        l = QLabel(text)
        l.setStyleSheet(f"color:{K_DIM}; font-family:Consolas; font-size:7pt; "
                        "font-weight:bold; letter-spacing:2px;")
        return l

    def do_login(self):
        u = self.user.text().strip()
        p = self.pw.text()
        if not u or not p:
            self.msg.setText("введите логин и пароль")
            return
        self.btn.setEnabled(False)
        self.msg.setText("")
        QTimer.singleShot(10, lambda: self._finish_verify(u, p))

    def _finish_verify(self, u, p):
        acc = auth.verify(u, p)
        self.btn.setEnabled(True)
        if not acc:
            self.msg.setText("неверный логин или пароль")
            self.pw.selectAll()
            self.pw.setFocus()
            return
        self.account = acc
        self.accept()

    def mousePressEvent(self, e):
        if e.button() == Qt.MouseButton.LeftButton:
            self._drag = e.globalPosition().toPoint() - self.frameGeometry().topLeft()

    def mouseMoveEvent(self, e):
        if self._drag is not None and (e.buttons() & Qt.MouseButton.LeftButton):
            self.move(e.globalPosition().toPoint() - self._drag)

    def mouseReleaseEvent(self, e):
        self._drag = None