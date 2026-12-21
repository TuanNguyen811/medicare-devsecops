from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import RedirectResponse, Response
from sqlalchemy.orm import Session

from medicare.appointment import service as appointment_service
from medicare.appointment.router import STATUS_LABELS
from medicare.auth.models import User
from medicare.auth.schemas import ProfileForm
from medicare.common import metrics
from medicare.common.auth import (
    authenticate,
    get_current_user,
    revoke_sessions,
    start_session,
)
from medicare.common.csrf import verify_csrf
from medicare.common.passwords import hash_password, verify_password
from medicare.common.templating import flash, render
from medicare.db import get_db

router = APIRouter()

LOGIN_ERROR = "Tên đăng nhập hoặc mật khẩu không đúng"
MIN_PASSWORD_LENGTH = 10
MAX_PASSWORD_LENGTH = 128  # bounds the work argon2 does on attacker-supplied input


@router.get("/login")
def login_form(request: Request) -> Response:
    return render(request, "login.html", {})


@router.post("/login", dependencies=[Depends(verify_csrf)])
def login(
    request: Request,
    username: str = Form(""),
    password: str = Form(""),
    db: Session = Depends(get_db),
) -> Response:
    user = None
    if (len(username) <= 50 and len(password) <= MAX_PASSWORD_LENGTH
            and "\x00" not in username and "\x00" not in password):
        user = authenticate(db, username, password, datetime.now(UTC))
    else:
        metrics.login_attempt(metrics.LOGIN_FAILURE)
    db.commit()  # persists the failed-attempt counter and lock
    if user is None:
        return render(request, "login.html", {"error": LOGIN_ERROR})
    start_session(request, user)
    return RedirectResponse("/", status_code=303)


@router.post("/logout", dependencies=[Depends(verify_csrf)])
def logout(request: Request, db: Session = Depends(get_db)) -> Response:
    user_id = request.session.get("user_id")
    user = db.get(User, user_id) if isinstance(user_id, int) else None
    if user is not None and request.session.get("sv") == user.session_version:
        revoke_sessions(user)  # a copied cookie must not outlive the logout
        db.commit()
    request.session.clear()
    return RedirectResponse("/login", status_code=303)


@router.get("/")
def home(
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Response:
    upcoming = appointment_service.upcoming_for(db, user, datetime.now(UTC))
    return render(request, "home.html", {
        "breadcrumbs": [], "upcoming": upcoming, "status_labels": STATUS_LABELS,
    })


@router.get("/account/profile")
def profile_form(request: Request, user: User = Depends(get_current_user)) -> Response:
    return render(request, "profile.html", _profile_ctx(user))


@router.post("/account/profile", dependencies=[Depends(verify_csrf)])
def update_profile(
    request: Request,
    form: Annotated[ProfileForm, Form()],
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Response:
    for field, value in form.model_dump(exclude={"csrf_token"}).items():
        setattr(user, field, value)
    db.commit()
    flash(request, "Đã cập nhật thông tin cá nhân")
    return RedirectResponse("/account/profile", status_code=303)


def _profile_ctx(user: User) -> dict:
    return {
        "values": {"full_name": user.full_name, "phone": user.phone or ""},
        "breadcrumbs": [("Trang chủ", "/"), ("Thông tin cá nhân", None)],
    }


@router.get("/account/password")
def password_form(request: Request, user: User = Depends(get_current_user)) -> Response:
    return render(request, "password.html", _password_ctx())


@router.post("/account/password", dependencies=[Depends(verify_csrf)])
def change_password(
    request: Request,
    current_password: str = Form(""),
    new_password: str = Form(""),
    confirm_password: str = Form(""),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Response:
    error = None
    if len(current_password) > MAX_PASSWORD_LENGTH or not verify_password(
        user.password_hash, current_password
    ):
        error = "Mật khẩu hiện tại không đúng"
    elif len(new_password) < MIN_PASSWORD_LENGTH:
        error = f"Mật khẩu mới phải có ít nhất {MIN_PASSWORD_LENGTH} ký tự"
    elif len(new_password) > MAX_PASSWORD_LENGTH:
        error = f"Mật khẩu mới không được dài quá {MAX_PASSWORD_LENGTH} ký tự"
    elif new_password != confirm_password:
        error = "Mật khẩu xác nhận không khớp"
    elif new_password == current_password:
        error = "Mật khẩu mới phải khác mật khẩu hiện tại"
    if error:
        return render(request, "password.html", _password_ctx() | {"error": error})
    user.password_hash = hash_password(new_password)
    revoke_sessions(user)  # sign out every other device
    db.commit()
    request.session["sv"] = user.session_version  # keep this session alive
    flash(request, "Đã đổi mật khẩu")
    return RedirectResponse("/", status_code=303)


def _password_ctx() -> dict:
    return {"breadcrumbs": [("Trang chủ", "/"), ("Đổi mật khẩu", None)]}
