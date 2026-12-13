# 法事の一覧を返す(GET /hoji)・1件追加する(POST。同じ内容は409)・1件削除する(DELETE)・1件更新する(PUT。別の行と同じ内容は409)API。データは Supabase(PostgreSQL)の public.hoji から読む。・書き込み(追加・更新・削除)には世話役の鍵、一覧には閲覧者か世話役の鍵が必要(X-API-Key)
import datetime
import logging
import os
from pathlib import Path
import secrets                        # 鍵を安全に比べる標準の部品

import psycopg                        # PostgreSQL に接続する部品
from dotenv import load_dotenv        # .env を読む部品
from fastapi import FastAPI, HTTPException
from fastapi import Path as PathParam  # URLの番号の検査(pathlib の Path と別の名前にする)
from fastapi import Depends                # 入口の前に実行する部品を指定する
from fastapi.security import APIKeyHeader  # HTTPヘッダーから鍵を受け取る部品
from psycopg.rows import dict_row     # 1行を「列名: 値」の辞書で受け取る指定
from pydantic import BaseModel, ConfigDict, Field, field_validator  # 入力チェックの部品

# このファイルと同じフォルダの .env だけを読む(親フォルダは探さない)。
# すでに環境変数に値があるときは、そちらが優先される。
# utf-8-sig はメモ帳の BOM があっても読める指定。interpolate=False は値の中の $ を置き換えない指定
load_dotenv(Path(__file__).resolve().parent / ".env", encoding="utf-8-sig", interpolate=False)

# uvicorn の画面(ログ)に出すための出力先
logger = logging.getLogger("uvicorn.error")

# アプリ本体。/docs は使えるようにし、/redoc は無効(05_fastapi と同じ)
app = FastAPI(redoc_url=None)


# ---- ここから下が追加分(認証: X-API-Key) ----

# 鍵は HTTP ヘッダー X-API-Key で受け取る。auto_error=False は、鍵が無いときの返し方を
# 下の関数に任せる指定。この部品があると、/docs に「Authorize」ボタンが出る
api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)


# 送られた鍵の役割を返す。"editor"(世話役)か "viewer"(閲覧者)。どちらでもなければ断る
def check_role(sent_key):
    viewer = os.environ.get("VIEWER_API_KEY", "").strip().encode("utf-8")
    editor = os.environ.get("EDITOR_API_KEY", "").strip().encode("utf-8")
    viewer_length = len(viewer.decode("utf-8"))
    editor_length = len(editor.decode("utf-8"))
    # 設定の検査。不備があれば、誰も通さない(理由は返さない)
    if viewer_length < 24 or editor_length < 24 or secrets.compare_digest(viewer, editor):
        raise HTTPException(status_code=500, detail="認証の設定がありません")

    # compare_digest は、かかる時間から鍵を推測されにくい比べ方。両方と必ず比べる
    sent = (sent_key or "").encode("utf-8")
    is_editor = secrets.compare_digest(sent, editor)
    is_viewer = secrets.compare_digest(sent, viewer)
    if is_editor:
        return "editor"
    if is_viewer:
        return "viewer"
    logger.warning("認証失敗(401)")  # 鍵の値は記録しない
    raise HTTPException(status_code=401, detail="認証が必要です")


# 一覧用: 閲覧者の鍵でも、世話役の鍵でも通す
def require_reader(sent_key: str | None = Depends(api_key_header)):
    check_role(sent_key)


# 書き込み用: 世話役の鍵だけを通す
def require_editor(sent_key: str | None = Depends(api_key_header)):
    if check_role(sent_key) != "editor":
        logger.warning("権限なし(403)")
        raise HTTPException(status_code=403, detail="この操作は許可されていません")


# 「GET /hoji が来たら、下の関数を実行する」という指定
@app.get("/hoji", dependencies=[Depends(require_reader)])
def get_hoji():
    # 接続文字列は秘密情報。返す内容にもログにも出さない
    url = os.environ.get("SUPABASE_DB_URL", "").strip()
    if not url:
        raise HTTPException(status_code=500, detail="接続の設定がありません")

    # リクエストのたびにDBへ接続する
    try:
        conn = psycopg.connect(
            url,
            sslmode="require",       # 通信の暗号化を必須にする
            connect_timeout=5,       # 5秒でつながらなければあきらめる
            prepare_threshold=None,  # 接続の仲介役(pooler)で困らないようにする
            row_factory=dict_row,
        )
    except Exception as error:
        # 例外の中身には接続先が含まれることがあるので、種類の名前だけを記録する
        logger.error("DB接続に失敗: %s", type(error).__name__)
        raise HTTPException(status_code=503, detail="データベースに接続できません") from None

    try:
        conn.read_only = True  # 読み取り専用(05_fastapi の mode=ro にあたる)
        # 日付順に読む(同じ日付なら id 順)
        rows = conn.execute(
            "SELECT id, date, name, person, place FROM public.hoji ORDER BY date, id"
        ).fetchall()
        # 日付型を "YYYY-MM-DD" の文字列にする(05_fastapi と同じJSONの形)
        for row in rows:
            row["date"] = row["date"].isoformat()
        return rows
    except Exception as error:
        logger.error("データの読み取りに失敗: %s", type(error).__name__)
        raise HTTPException(status_code=500, detail="データの読み取りに失敗しました") from None
    finally:
        conn.close()  # 成功でも失敗でも必ず閉じる


# ---- ここから下が追加分(POST /hoji) ----

# 受け取る入力の「形」の宣言(05_fastapi と同じ)。合わない入力は、FastAPI が自動で 422 で断る
class HojiIn(BaseModel):
    # 文字の前後の空白は、チェックの前に取り除く
    model_config = ConfigDict(str_strip_whitespace=True)

    # 日付: 「数字4桁-数字2桁-数字2桁」の形だけ通す。... は「必須」の意味
    date: str = Field(..., pattern=r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")
    # 空欄・空白だけは不可。長さは最大100文字(空白を除いたあと)
    name: str = Field(..., min_length=1, max_length=100)
    person: str = Field(..., min_length=1, max_length=100)
    place: str = Field(..., min_length=1, max_length=100)

    # 形が合ったあとで、実在する日付かを調べる
    @field_validator("date")
    @classmethod
    def check_date_exists(cls, value):
        datetime.date.fromisoformat(value)  # 実在しないと ValueError → 422
        return value


# 重複(UNIQUE 違反)かどうかを、エラー文ではなく SQLSTATE の番号で判定する
def is_duplicate(error):
    return getattr(error, "sqlstate", None) == "23505"


# 「POST /hoji が来たら、下の関数を実行する」という指定。成功時の状態は 201(作成した)
@app.post("/hoji", status_code=201, dependencies=[Depends(require_editor)])
def add_hoji(item: HojiIn):
    # 接続文字列は秘密情報。返す内容にもログにも出さない
    url = os.environ.get("SUPABASE_DB_URL", "").strip()
    if not url:
        raise HTTPException(status_code=500, detail="接続の設定がありません")

    # 書き込み用の接続。GET と違い、読み取り専用にはしない
    try:
        conn = psycopg.connect(
            url,
            sslmode="require",
            connect_timeout=5,
            prepare_threshold=None,
            row_factory=dict_row,
        )
    except Exception as error:
        logger.error("DB接続に失敗: %s sqlstate=%s",
                     type(error).__name__, getattr(error, "sqlstate", None))
        raise HTTPException(status_code=503, detail="データベースに接続できません") from None

    try:
        # 値は必ず %s で渡す(SQL文に文字をつなげない)。RETURNING は入った行を返す指定
        row = conn.execute(
            "INSERT INTO public.hoji (date, name, person, place) VALUES (%s, %s, %s, %s) "
            "RETURNING id, date, name, person, place",
            (datetime.date.fromisoformat(item.date), item.name, item.person, item.place),
        ).fetchone()
        row["date"] = row["date"].isoformat()  # 確定の前に変換する(失敗時に行を残さない)
        conn.commit()  # ここで追加が確定する
        return row
    except Exception as error:
        # DETAIL や入力値が含まれることがあるので、種類の名前と番号だけを記録する
        logger.error("データの書き込みに失敗: %s sqlstate=%s",
                     type(error).__name__, getattr(error, "sqlstate", None))
        if is_duplicate(error):
            conn.rollback()  # 取り消してから 409
            raise HTTPException(status_code=409, detail="同じ内容の法事が、すでにあります") from None
        raise HTTPException(status_code=500, detail="データの書き込みに失敗しました") from None
    finally:
        conn.close()  # 成功でも失敗でも必ず閉じる(確定していない変更は残らない)


# ---- ここから下が追加分(DELETE /hoji/{hoji_id}) ----

# 「DELETE /hoji/(番号) が来たら、下の関数を実行する」という指定。成功時の状態は 200
@app.delete("/hoji/{hoji_id}", dependencies=[Depends(require_editor)])
def delete_hoji(
    # URLの番号(05_fastapi と同じ検査)。整数で、1以上1000000000以下だけ通す。
    # 範囲外・文字・小数は 422。削除する行は、この番号だけで決まる
    hoji_id: int = PathParam(..., ge=1, le=1000000000),
):
    # 接続文字列は秘密情報。返す内容にもログにも出さない
    url = os.environ.get("SUPABASE_DB_URL", "").strip()
    if not url:
        raise HTTPException(status_code=500, detail="接続の設定がありません")

    # 書き込み用の接続(POST と同じ作り方)
    try:
        conn = psycopg.connect(
            url,
            sslmode="require",
            connect_timeout=5,
            prepare_threshold=None,
            row_factory=dict_row,
        )
    except Exception as error:
        logger.error("DB接続に失敗: %s sqlstate=%s",
                     type(error).__name__, getattr(error, "sqlstate", None))
        raise HTTPException(status_code=503, detail="データベースに接続できません") from None

    try:
        # 番号が hoji_id の行だけを消す。値は必ず %s で渡す。
        # WHERE を付けないと全行が消えるので、必ず付ける。確定した削除は元に戻せない
        count = conn.execute("DELETE FROM public.hoji WHERE id = %s", (hoji_id,)).rowcount
        if count == 1:
            conn.commit()  # ここで削除が確定する
        else:
            conn.rollback()  # 1件でなければ、何も確定しない
    except Exception as error:
        logger.error("データの削除に失敗: %s sqlstate=%s",
                     type(error).__name__, getattr(error, "sqlstate", None))
        raise HTTPException(status_code=500, detail="データの削除に失敗しました") from None
    finally:
        conn.close()  # 成功でも失敗でも必ず閉じる

    # 件数で返す内容を分ける(try の中で 404 を出すと、上の except に捕まるので、外に置く)
    if count == 1:
        return {"message": "削除しました"}
    if count == 0:
        # その番号の行がない(もう消えている場合も含む)
        raise HTTPException(status_code=404, detail="対象の法事が見つかりません")
    logger.error("想定外の削除件数")
    raise HTTPException(status_code=500, detail="データの削除に失敗しました")


# ---- ここから下が追加分(PUT /hoji/{hoji_id}) ----

# 「PUT /hoji/(番号) が来たら、下の関数を実行する」という指定。成功時の状態は 200
@app.put("/hoji/{hoji_id}", dependencies=[Depends(require_editor)])
def update_hoji(
    # 本文の入力チェックは、追加(POST)と同じ HojiIn。本文に id があっても使わない
    item: HojiIn,
    # URLの番号(DELETE と同じ検査)。範囲外・文字・小数は 422
    hoji_id: int = PathParam(..., ge=1, le=1000000000),
):
    # 接続文字列は秘密情報。返す内容にもログにも出さない
    url = os.environ.get("SUPABASE_DB_URL", "").strip()
    if not url:
        raise HTTPException(status_code=500, detail="接続の設定がありません")

    # 書き込み用の接続(POST と同じ作り方)
    try:
        conn = psycopg.connect(
            url,
            sslmode="require",
            connect_timeout=5,
            prepare_threshold=None,
            row_factory=dict_row,
        )
    except Exception as error:
        logger.error("DB接続に失敗: %s sqlstate=%s",
                     type(error).__name__, getattr(error, "sqlstate", None))
        raise HTTPException(status_code=503, detail="データベースに接続できません") from None

    try:
        # 番号が hoji_id の行だけを書き換える(WHERE id = %s)。値は必ず %s で渡す。
        # RETURNING は、書き換えたあとの行を返す指定
        rows = conn.execute(
            "UPDATE public.hoji SET date = %s, name = %s, person = %s, place = %s "
            "WHERE id = %s RETURNING id, date, name, person, place",
            (datetime.date.fromisoformat(item.date), item.name, item.person, item.place, hoji_id),
        ).fetchall()
        count = len(rows)
        if count == 1:
            rows[0]["date"] = rows[0]["date"].isoformat()  # 確定の前に変換する
            conn.commit()  # ここで更新が確定する
        else:
            conn.rollback()  # 1件でなければ、何も確定しない
    except Exception as error:
        # DETAIL や入力値が含まれることがあるので、種類の名前と番号だけを記録する
        logger.error("データの更新に失敗: %s sqlstate=%s",
                     type(error).__name__, getattr(error, "sqlstate", None))
        if is_duplicate(error):
            conn.rollback()  # 取り消してから 409
            raise HTTPException(status_code=409, detail="同じ内容の法事が、すでにあります") from None
        raise HTTPException(status_code=500, detail="データの更新に失敗しました") from None
    finally:
        conn.close()  # 成功でも失敗でも必ず閉じる

    # 件数で返す内容を分ける(404 は try の外で出す)
    if count == 1:
        return rows[0]
    if count == 0:
        raise HTTPException(status_code=404, detail="対象の法事が見つかりません")
    logger.error("想定外の更新件数")
    raise HTTPException(status_code=500, detail="データの更新に失敗しました")
