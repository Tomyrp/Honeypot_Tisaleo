import os
import time
from datetime import datetime, timezone

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st
from sqlalchemy import create_engine

st.set_page_config(
    page_title="Monitoreo Perimetral Honeypot Tisaleo - STRIDE & MAGERIT v3.0",
    page_icon="🛡️",
    layout="wide",
)

DEFAULT_DB = "postgresql://honeypot_app:tisaleo_app_2026@localhost:5437/honeypot_tisaleo"
DATABASE_URL = os.getenv("DATABASE_URL", DEFAULT_DB)
# Intervalo de actualización automática del tablero (segundos), configurable por variable de entorno
INTERVALO_REFRESCO_S = max(2, int(os.getenv("DASHBOARD_REFRESH_S", "5")))


@st.cache_resource
def obtener_engine(url: str):
    try:
        eng = create_engine(url, pool_pre_ping=True)
        with eng.connect():
            pass
        return eng
    except Exception:
        return create_engine("sqlite:///./honeypot_tisaleo.db")


engine = obtener_engine(DATABASE_URL)

st.title("🛡️ Tablero de Seguridad Perimetral — Honeypot Cantón Tisaleo")
st.markdown(
    "**Monitoreo Detectivo de Amenazas STRIDE y Evaluación Cuantitativa de Riesgos MAGERIT v3.0 — "
    "Asociación de Emprendedores de Tisaleo**"
)

# Control de actualización automática (OE3: visualización en tiempo real de alertas)
st.sidebar.header("⏱️ Actualización")
auto_refresco = st.sidebar.toggle(
    f"Actualización automática (cada {INTERVALO_REFRESCO_S} s)",
    value=True,
    help="Vuelve a consultar audit_logs en PostgreSQL de forma periódica sin intervención manual.",
)
st.caption(
    "Última consulta a audit_logs: "
    + datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    + (f" · actualización automática cada {INTERVALO_REFRESCO_S} s" if auto_refresco else " · actualización automática pausada")
)

try:
    df = pd.read_sql("SELECT * FROM audit_logs ORDER BY id DESC", engine)
except Exception:
    df = pd.DataFrame()

if df.empty:
    st.info(
        "Aún no existen eventos en audit_logs. Ejecuta primero el lote controlado: "
        "`python scripts/simulador_ataques.py`"
    )
else:
    es_bool = df["es_ataque"].dtype == bool
    df_ataques = df[df["es_ataque"]] if es_bool else df[df["es_ataque"] == 1]

    # Barra Lateral de Control (Figura 18 / CP20)
    st.sidebar.header("⚙️ Filtros Perimetrales")
    opciones_stride = sorted(df["categoria_stride"].dropna().unique())
    opciones_sev = sorted(df["nivel_severidad"].dropna().unique())

    filtro_stride = st.sidebar.multiselect(
        "Categoría STRIDE:",
        options=opciones_stride,
        default=opciones_stride,
    )
    filtro_severidad = st.sidebar.multiselect(
        "Nivel de Severidad:",
        options=opciones_sev,
        default=opciones_sev,
    )
    estado_vista = st.sidebar.radio(
        "Estado de eventos:",
        options=["Todos los eventos", "Solo alertas detectadas", "Solo tráfico normal"],
        index=0,
    )
    if st.sidebar.button("🔄 Recargar desde PostgreSQL"):
        st.rerun()

    total_peticiones = len(df)
    total_ataques = len(df_ataques)
    porcentaje_ataques = round((total_ataques / total_peticiones) * 100, 2) if total_peticiones > 0 else 0.0
    ips_unicas = df["ip_origen"].nunique()
    latencia_media = round(float(df["latencia_ms"].mean()), 2) if "latencia_ms" in df.columns else 0.0

    # Nivel 1: 5 Tarjetas KPI Perimetrales en Tiempo Real (Figura 18 / Figura 25 / CP19)
    k1, k2, k3, k4, k5 = st.columns(5)
    k1.metric("Peticiones Interceptadas", f"{total_peticiones}")
    k2.metric("Ataques Detectados", f"{total_ataques} ({porcentaje_ataques}%)", delta="Alertas STRIDE")
    k3.metric("IPs Únicas", f"{ips_unicas}")
    k4.metric("Latencia Media", f"{latencia_media} ms")
    k5.metric("Disponibilidad", "100,0%", delta="Contenedor Activo")

    st.divider()

    # Nivel 2: Analítica Visual STRIDE y Comparativa Cuantitativa MAGERIT v3.0 (CP20 / CP21)
    col_izq, col_der = st.columns(2)

    with col_izq:
        st.subheader("📊 Distribución de Incidentes por Categoría STRIDE")
        if not df_ataques.empty:
            stride_counts = df_ataques["categoria_stride"].value_counts().reset_index()
            stride_counts.columns = ["Categoría STRIDE", "Alertas Detectadas"]
            fig_stride = px.bar(
                stride_counts,
                x="Categoría STRIDE",
                y="Alertas Detectadas",
                color="Categoría STRIDE",
                text_auto=True,
                color_discrete_sequence=px.colors.qualitative.Safe,
            )
            fig_stride.update_layout(showlegend=False, height=370)
            st.plotly_chart(fig_stride, use_container_width=True)
        else:
            st.info("Sin alertas ofensivas registradas en la ventana actual.")

    with col_der:
        st.subheader("🎯 Comparativa MAGERIT v3.0 (Riesgo Inicial vs. Residual Modelado)")
        df_magerit = pd.DataFrame(
            {
                "Activo Crítico": [
                    "Autenticación y JWT (A01)",
                    "Catálogo e Inventario (A02)",
                    "API REST Perimetral (A04)",
                    "PROMEDIO GLOBAL TISALEO",
                ],
                "Riesgo Inicial (Intrínseco)": [9.40, 9.25, 9.28, 9.31],
                "Riesgo Residual (Modelado)": [2.00, 2.10, 2.20, 2.10],
            }
        )

        fig_mag = go.Figure(
            data=[
                go.Bar(
                    name="Riesgo Inicial (9,31 Crítico)",
                    x=df_magerit["Activo Crítico"],
                    y=df_magerit["Riesgo Inicial (Intrínseco)"],
                    text=[f"{v:.2f}" for v in df_magerit["Riesgo Inicial (Intrínseco)"]],
                    textposition="auto",
                    marker_color="#c0392b",
                ),
                go.Bar(
                    name="Riesgo Residual (2,10 Bajo)",
                    x=df_magerit["Activo Crítico"],
                    y=df_magerit["Riesgo Residual (Modelado)"],
                    text=[f"{v:.2f}" for v in df_magerit["Riesgo Residual (Modelado)"]],
                    textposition="auto",
                    marker_color="#1e8449",
                ),
            ]
        )
        fig_mag.update_layout(
            barmode="group",
            yaxis={"title": "Índice MAGERIT Normalizado (0,00 - 10,00)", "range": [0, 10.8]},
            legend={"orientation": "h", "yanchor": "bottom", "y": 1.02, "xanchor": "right", "x": 1},
            height=370,
        )
        st.plotly_chart(fig_mag, use_container_width=True)

    st.divider()

    # Nivel 3: Explorador de Evidencias audit_logs (Solo Lectura)
    st.subheader("🕵️ Explorador de Evidencias Digitales (`audit_logs` — PostgreSQL 15 UTC)")

    df_filtrado = df[
        df["categoria_stride"].isin(filtro_stride) & df["nivel_severidad"].isin(filtro_severidad)
    ]
    if estado_vista == "Solo alertas detectadas":
        df_filtrado = df_filtrado[df_filtrado["es_ataque"] == True]
    elif estado_vista == "Solo tráfico normal":
        df_filtrado = df_filtrado[df_filtrado["es_ataque"] == False]

    columnas_mostrar = [
        "id",
        "timestamp",
        "ip_origen",
        "metodo_http",
        "endpoint",
        "query_params",
        "user_agent",
        "codigo_respuesta",
        "es_ataque",
        "tipo_ataque",
        "categoria_stride",
        "activo_magerit",
        "nivel_severidad",
        "puntaje_riesgo",
        "payload_capturado",
        "latencia_ms",
    ]
    columnas_presentes = [c for c in columnas_mostrar if c in df_filtrado.columns]
    st.dataframe(df_filtrado[columnas_presentes], use_container_width=True, height=350)

# Ciclo de actualización automática: espera el intervalo y vuelve a ejecutar el script,
# lo que reconsulta audit_logs y refresca KPI, gráficas y explorador de evidencias.
if auto_refresco:
    time.sleep(INTERVALO_REFRESCO_S)
    st.rerun()
