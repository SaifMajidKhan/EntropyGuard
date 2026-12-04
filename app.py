
"""EntropyGuard cybersecurity dashboard."""

from pathlib import Path

import pandas as pd
import plotly.express as px
import streamlit as st

from src.entropy import calculate_entropy
from src.file_analyzer import analyze_file
from demo.evaluate_detection import calculate_metrics

from tempfile import TemporaryDirectory


st.set_page_config(
    page_title="EntropyGuard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)


LOGS = Path("logs")

RISK_COLORS = {
    "HIGH_RISK": "#EF4444",
    "SUSPICIOUS": "#F59E0B",
    "NORMAL": "#10B981",
    "BASELINE": "#3B82F6",
    "INFORMATIONAL": "#94A3B8",
    "INSUFFICIENT_DATA": "#A78BFA",
    "ERROR": "#F87171",
}


def load_styles():
    """Load the EntropyGuard design system."""

    css_path = (
        Path(__file__).resolve().parent
        / "assets"
        / "styles.css"
    )

    css = css_path.read_text(encoding="utf-8")

    st.markdown(
        f"<style>{css}</style>",
        unsafe_allow_html=True,
    )


load_styles()


def load_csv(filename):
    """Load a generated CSV file safely."""

    path = LOGS / filename

    if not path.exists():
        return pd.DataFrame()

    try:
        return pd.read_csv(path)

    except (
        OSError,
        pd.errors.EmptyDataError,
        pd.errors.ParserError,
    ):
        return pd.DataFrame()



def style_chart(fig):
    """Apply the EntropyGuard chart design system."""

    fig.update_layout(
        template="plotly_dark",
        paper_bgcolor="#111C2C",
        plot_bgcolor="#111C2C",

        font=dict(
            family="Arial, sans-serif",
            color="#94A3B8",
            size=12,
        ),

        title_font=dict(
            size=16,
            color="#E2E8F0",
        ),

        margin=dict(
            l=25,
            r=25,
            t=45,
            b=25,
        ),

        legend_title_text="",

        hoverlabel=dict(
            bgcolor="#172638",
            bordercolor="#34D399",
            font_color="#E2E8F0",
        ),
    )

    fig.update_xaxes(
        gridcolor="#243347",
        linecolor="#243347",
        zerolinecolor="#243347",
    )

    fig.update_yaxes(
        gridcolor="#243347",
        linecolor="#243347",
        zerolinecolor="#243347",
    )

    return fig


def boolean_values(series):
    """Convert CSV boolean values consistently."""

    return (
        series.astype(str)
        .str.lower()
        .eq("true")
        .tolist()
    )


def show_risk(risk):
    """Display an appropriate risk notification."""

    if risk == "HIGH_RISK":
        st.error("HIGH RISK — Potential encryption-like activity")

    elif risk == "SUSPICIOUS":
        st.warning("SUSPICIOUS — Significant entropy increase")

    elif risk == "NORMAL":
        st.success("NORMAL — No suspicious entropy increase")

    else:
        st.info(risk)


def overview():
    """Display the project overview."""

    st.title("Security Overview")

    st.caption(
        "Entropy-based detection of suspicious file changes"
    )

    events = load_csv("events.csv")
    samples = load_csv("sample_evaluation.csv")
    detection = load_csv("detection_evaluation.csv")

    total_events = len(events)

    high_risk = (
        int((events["risk"] == "HIGH_RISK").sum())
        if not events.empty
        else 0
    )

    accuracy = "N/A"
    false_positive_rate = "N/A"

    if not detection.empty:
        metrics = calculate_metrics(
            boolean_values(
                detection["actual_encryption"]
            ),
            boolean_values(
                detection["baseline_flag"]
            ),
        )

        accuracy = f"{metrics['Accuracy']:.2%}"

        false_positive_rate = (
            f"{metrics['False positive rate']:.2%}"
        )

    a, b, c, d = st.columns(4)

    a.metric("Recorded Events", total_events)
    b.metric("High-Risk Events", high_risk)
    c.metric("Experimental Accuracy", accuracy)
    d.metric("False Positive Rate", false_positive_rate)

    st.caption(
        "Accuracy and false positive rate refer only "
        "to the controlled evaluation dataset."
    )

    left, right = st.columns([3, 2])

    with left:
        st.subheader("File Entropy Comparison")

        if samples.empty:
            st.info("Run the sample evaluation first.")

        else:
            fig = px.bar(
                samples,
                x="file_type",
                y="average_entropy",
                color="file_type",
                text_auto=".3f",
                color_discrete_sequence=[
                    "#14B8A6",
                    "#60A5FA",
                    "#F59E0B",
                    "#EF4444",
                ],
                labels={
                    "file_type": "File type",
                    "average_entropy": "Average entropy",
                },
            )

            fig.add_hline(
                y=7.5,
                line_dash="dash",
                line_color="#EF4444",
                annotation_text="7.5 reference",
            )

            fig.update_yaxes(range=[0, 8.5])
            fig.update_layout(showlegend=False)

            st.plotly_chart(
                style_chart(fig),
                use_container_width=True,
            )

            st.caption(
                "The dashed line is a visual reference. "
                "The absolute detector uses maximum block entropy, "
                "not average entropy."
            )

    with right:
        st.subheader("Event Distribution")

        if events.empty:
            st.info("No monitoring events recorded yet.")

        else:
            counts = (
                events["risk"]
                .value_counts()
                .rename_axis("risk")
                .reset_index(name="count")
            )

            fig = px.pie(
                counts,
                names="risk",
                values="count",
                hole=0.65,
                color="risk",
                color_discrete_map=RISK_COLORS,
            )

            st.plotly_chart(
                style_chart(fig),
                use_container_width=True,
            )

    st.subheader("Recent Security Events")

    if not events.empty:
        columns = [
            "timestamp",
            "file_name",
            "event_type",
            "risk",
            "message",
        ]

        st.dataframe(
            events[columns].tail(10).iloc[::-1],
            use_container_width=True,
            hide_index=True,
        )

    else:
        st.info("Start the folder monitor to record events.")

    st.subheader("Detection Configuration")

    a, b, c, d = st.columns(4)

    a.metric("Block Size", "4 KiB")
    b.metric("High Entropy", "7.5")
    c.metric("Entropy Increase", "1.5")
    d.metric("Polling Interval", "1 sec")


@st.fragment(run_every="2s")
def live_event_feed():
    """Refresh recorded monitoring events automatically."""

    events = load_csv("events.csv")

    if events.empty:
        st.info("No security events recorded.")
        return

    total = len(events)

    high_risk = int(
        (events["risk"] == "HIGH_RISK").sum()
    )

    suspicious = int(
        (events["risk"] == "SUSPICIOUS").sum()
    )

    normal = int(
        (events["risk"] == "NORMAL").sum()
    )

    a, b, c, d = st.columns(4)

    a.metric("Total Events", total)
    b.metric("High Risk", high_risk)
    c.metric("Suspicious", suspicious)
    d.metric("Normal", normal)

    latest = events.iloc[-1]

    st.subheader("Latest Recorded Event")

    show_risk(latest["risk"])

    st.write(
        f"**File:** {latest['file_name']} | "
        f"**Event:** {latest['event_type']}"
    )

    st.caption(str(latest["timestamp"]))

    selected = st.multiselect(
        "Filter by risk",
        options=sorted(
            events["risk"].unique().tolist()
        ),
    )

    filtered = events

    if selected:
        filtered = events[
            events["risk"].isin(selected)
        ]

    columns = [
        "timestamp",
        "file_name",
        "event_type",
        "previous_entropy",
        "current_entropy",
        "entropy_change",
        "high_risk_blocks",
        "risk",
        "message",
    ]

    st.dataframe(
        filtered[columns].iloc[::-1],
        use_container_width=True,
        hide_index=True,
    )

    st.download_button(
        "Export Security Events",
        data=filtered.to_csv(index=False),
        file_name="entropyguard_events.csv",
        mime="text/csv",
    )


def live_events():
    """Display automatically refreshed event logs."""

    st.title("Live Security Events")

    st.caption(
        "Event feed refreshes every two seconds. "
        "The folder monitor runs separately."
    )

    st.code(
        "python -m demo.monitor_demo",
        language="powershell",
    )

    live_event_feed()


def file_analysis():
    """Analyze an uploaded file without modifying it."""

    st.title("File Entropy Analyzer")

    st.caption(
        "Inspect byte distribution and block-wise "
        "Shannon entropy."
    )

    uploaded = st.file_uploader(
        "Choose a harmless sample file",
        type=None,
    )

    block_size = st.selectbox(
        "Analysis block size",
        options=[1024, 2048, 4096, 8192, 16384],
        index=2,
    )

    if uploaded is None:
        st.info("Upload a sample file to begin analysis.")
        return

    data = uploaded.getvalue()

    if len(data) > 20 * 1024 * 1024:
        st.warning("Please select a file below 20 MiB.")
        return

    with TemporaryDirectory() as directory:
        path = Path(directory) / "sample.bin"
        path.write_bytes(data)

        profile = analyze_file(
            path,
            block_size=block_size,
        )

    st.subheader(uploaded.name)

    a, b, c, d = st.columns(4)

    a.metric(
        "Average Block Entropy",
        f"{profile['average_entropy']:.4f}",
    )

    b.metric(
        "Maximum Block Entropy",
        f"{profile['max_entropy']:.4f}",
    )

    c.metric(
        "File Size",
        f"{len(data):,} bytes",
    )

    d.metric(
        "Total Blocks",
        profile["total_blocks"],
    )

    st.write(
        f"**Whole-file Shannon entropy:** "
        f"{calculate_entropy(data):.4f} bits/byte"
    )

    if profile["max_entropy"] >= 7.5:
        st.warning(
            "High entropy detected. This may indicate "
            "compression or encryption and is not "
            "proof of ransomware."
        )

    else:
        st.info(
            "No block exceeded the absolute entropy "
            "threshold. This does not establish safety."
        )

    blocks = pd.DataFrame(profile["blocks"])

    if blocks.empty:
        st.info("The uploaded file is empty.")
        return

    fig = px.line(
        blocks,
        x="block_index",
        y="entropy",
        markers=True,
        title="Block-wise Entropy Profile",
        labels={
            "block_index": "Block index",
            "entropy": "Entropy (bits/byte)",
        },
        color_discrete_sequence=["#14B8A6"],
    )

    fig.add_hline(
        y=7.5,
        line_dash="dash",
        line_color="#EF4444",
    )

    fig.update_yaxes(range=[0, 8.5])

    st.plotly_chart(
        style_chart(fig),
        use_container_width=True,
    )

    st.subheader("Block Analysis Details")

    st.dataframe(
        blocks,
        use_container_width=True,
        hide_index=True,
    )

    st.download_button(
        "Export Block Analysis",
        data=blocks.to_csv(index=False),
        file_name="block_analysis.csv",
        mime="text/csv",
    )


def evaluation():
    """Display experimental detection and performance results."""

    st.title("Experimental Evaluation")

    detection = load_csv("detection_evaluation.csv")
    benchmark = load_csv("benchmark.csv")
    thresholds = load_csv("threshold_evaluation.csv")
    samples = load_csv("sample_evaluation.csv")

    tab1, tab2, tab3, tab4 = st.tabs([
        "Detection Accuracy",
        "Performance",
        "Configuration",
        "Sample Dataset",
    ])

    with tab1:
        if detection.empty:
            st.info("Run demo.evaluate_detection first.")

        else:
            actual = boolean_values(
                detection["actual_encryption"]
            )

            absolute = calculate_metrics(
                actual,
                boolean_values(
                    detection["absolute_flag"]
                ),
            )

            baseline = calculate_metrics(
                actual,
                boolean_values(
                    detection["baseline_flag"]
                ),
            )

            rows = []

            for metric in [
                "Accuracy",
                "Precision",
                "Recall",
                "False positive rate",
            ]:
                rows.append({
                    "Metric": metric,
                    "Absolute Entropy": absolute[metric] * 100,
                    "EntropyGuard": baseline[metric] * 100,
                })

            comparison = pd.DataFrame(rows)

            chart_data = comparison.melt(
                id_vars="Metric",
                var_name="Method",
                value_name="Percentage",
            )

            fig = px.bar(
                chart_data,
                x="Metric",
                y="Percentage",
                color="Method",
                barmode="group",
                text_auto=".1f",
                color_discrete_sequence=[
                    "#64748B",
                    "#14B8A6",
                ],
            )

            fig.update_yaxes(range=[0, 110])

            st.plotly_chart(
                style_chart(fig),
                use_container_width=True,
            )

            st.subheader("Confusion Matrix Counts")

            matrix = pd.DataFrame({
                "Absolute Entropy": {
                    k: absolute[k]
                    for k in ["TP", "TN", "FP", "FN"]
                },
                "EntropyGuard": {
                    k: baseline[k]
                    for k in ["TP", "TN", "FP", "FN"]
                },
            })

            st.dataframe(
                matrix,
                use_container_width=True,
            )

            st.subheader("Controlled Test Scenarios")

            st.dataframe(
                detection,
                use_container_width=True,
                hide_index=True,
            )

            st.caption(
                "Only HIGH_RISK counts as a positive "
                "EntropyGuard detection in this experiment."
            )

    with tab2:
        if benchmark.empty:
            st.info("Run demo.benchmark first.")

        else:
            size = st.selectbox(
                "File size (MiB)",
                sorted(
                    benchmark["file_size_mib"]
                    .unique()
                    .tolist()
                ),
            )

            selected = benchmark[
                benchmark["file_size_mib"] == size
            ]

            left, right = st.columns(2)

            with left:
                fig = px.line(
                    selected,
                    x="block_size",
                    y="median_time_ms",
                    markers=True,
                    title="Analysis Time",
                    color_discrete_sequence=["#14B8A6"],
                )

                st.plotly_chart(
                    style_chart(fig),
                    use_container_width=True,
                )

            with right:
                fig = px.bar(
                    selected,
                    x="block_size",
                    y="peak_memory_kib",
                    title="Peak Traced Python Memory",
                    color_discrete_sequence=["#60A5FA"],
                )

                st.plotly_chart(
                    style_chart(fig),
                    use_container_width=True,
                )

            st.dataframe(
                benchmark,
                use_container_width=True,
                hide_index=True,
            )

    with tab3:
        if thresholds.empty:
            st.info("Run demo.tune_thresholds first.")

        else:
            display = thresholds.copy()

            for column in [
                "accuracy",
                "precision",
                "recall",
                "false_positive_rate",
            ]:
                display[column] = (
                    display[column] * 100
                ).round(2)

            st.dataframe(
                display,
                use_container_width=True,
                hide_index=True,
            )

            st.info(
                "Selected configuration: 4096-byte blocks, "
                "7.5 high-entropy threshold, and "
                "1.5 entropy-increase threshold."
            )

            st.caption(
                "Results are exploratory and based on "
                "the same controlled dataset."
            )

    with tab4:
        if samples.empty:
            st.info("Run demo.evaluate_samples first.")

        else:
            st.dataframe(
                samples,
                use_container_width=True,
                hide_index=True,
            )

            fig = px.bar(
                samples,
                x="file_type",
                y=[
                    "average_entropy",
                    "max_entropy",
                    "min_entropy",
                ],
                barmode="group",
                title="Sample Entropy Statistics",
            )

            st.plotly_chart(
                style_chart(fig),
                use_container_width=True,
            )


def about():
    """Display project information and limitations."""

    st.title("About EntropyGuard")

    st.markdown(
        """
        ### Ransomware Detection Using Entropy

        EntropyGuard is an educational security prototype
        that identifies suspicious increases in file entropy.

        ### Core features

        - Custom Shannon entropy implementation
        - Configurable block-wise file analysis
        - Baseline-aware entropy change detection
        - Automatic folder monitoring
        - Persistent CSV security event logging
        - Controlled AES evaluation
        - Experimental performance benchmarking

        ### Limitations

        - High entropy does not prove ransomware activity.
        - Already high-entropy files may evade detection.
        - Small or non-comparable blocks may be skipped.
        - Polling may miss short-lived file changes.
        - Baselines are stored in memory.
        - The detector does not automatically block attacks.
        - Experimental results do not establish
          production-level detection accuracy.

        ### Ethical scope

        All experiments use harmless synthetic data.
        No real ransomware is executed.
        Monitoring does not modify protected files.

        **Information Security Semester Project**

        Riphah International University — BSCS
        """
    )



with st.sidebar:

    st.markdown(
        """
        <div class="eg-brand">
            <div class="eg-logo">
                <svg width="26" height="26"
                     viewBox="0 0 24 24"
                     fill="none"
                     stroke="#34d399"
                     stroke-width="1.8"
                     stroke-linecap="round"
                     stroke-linejoin="round">
                    <path d="M12 22s8-4 8-11V5
                             l-8-3-8 3v6
                             c0 7 8 11 8 11z"/>
                    <path d="m9 12 2 2 4-4"/>
                </svg>
            </div>
            <div>
                <div class="eg-brand-name">
                    EntropyGuard
                </div>
                <div class="eg-brand-subtitle">
                    THREAT INTELLIGENCE
                </div>
            </div>
        </div>

        <div class="eg-status">
            <span class="eg-status-dot"></span>
            Detection engine ready
        </div>

        <div class="eg-section-label">
            WORKSPACE
        </div>
        """,
        unsafe_allow_html=True,
    )

    navigation = {
        "Overview": "◈   Overview",
        "Live Events": "ϟ   Live Events",
        "File Analyzer": "⌕   File Analyzer",
        "Evaluation": "▥   Evaluation",
        "About": "ⓘ   About",
    }

    page = st.radio(
        "Navigation",
        options=list(navigation.keys()),
        format_func=lambda item: navigation[item],
        label_visibility="collapsed",
        key="main_navigation",
    )

    st.divider()

    st.markdown(
        """
        <div class="eg-section-label">
            ENGINE CONFIGURATION
        </div>

        <div class="eg-config">

            <div class="eg-config-row">
                <span>Block size</span>
                <span class="eg-config-value">4 KiB</span>
            </div>

            <div class="eg-config-row">
                <span>Entropy threshold</span>
                <span class="eg-config-value">7.5</span>
            </div>

            <div class="eg-config-row">
                <span>Entropy delta</span>
                <span class="eg-config-value">1.5</span>
            </div>

            <div class="eg-config-row">
                <span>Polling interval</span>
                <span class="eg-config-value">1s</span>
            </div>

        </div>
        """,
        unsafe_allow_html=True,
    )

    st.markdown(
        """
        <div class="eg-section-label">
            DETECTION METHOD
        </div>
        """,
        unsafe_allow_html=True,
    )

    st.caption(
        "Shannon entropy with baseline-aware "
        "block comparison."
    )

    st.divider()

    st.markdown(
        """
        <div class="eg-footer">
            <span class="eg-version">
                ENTROPYGUARD V1.0
            </span>
            <br>
            Information Security Project
            <br>
            Riphah International University
        </div>
        """,
        unsafe_allow_html=True,
    )



if page == "Overview":
    overview()

elif page == "Live Events":
    live_events()

elif page == "File Analyzer":
    file_analysis()

elif page == "Evaluation":
    evaluation()

else:
    about()
