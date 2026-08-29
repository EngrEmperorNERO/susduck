ORANGE = "#ff8a1f"
AMBER = "#ffc14d"
BACKGROUND = "#080706"
PANEL = "#12100d"
PANEL_ALT = "#19150f"
TEXT = "#e8e5df"
MUTED = "#908b82"
BORDER = "#4b4034"

APP_CSS = r"""
Screen {
    background: #080706;
    color: #e8e5df;
}

#brand-header {
    height: 3;
    padding: 0 2;
    content-align: left middle;
    background: #12100d;
    color: #ff8a1f;
    border-bottom: solid #ff8a1f;
    text-style: bold;
}

#main-grid {
    height: 1fr;
    layout: horizontal;
    padding: 0 1;
}

#identity-panel {
    width: 24%;
    max-width: 30;
    min-width: 23;
    margin-right: 1;
    border: round #4b4034;
    background: #12100d;
    padding: 0 1;
}

#identity-title {
    height: 3;
    content-align: center middle;
    color: #ff8a1f;
    text-style: bold;
}

#mascot {
    height: 11;
    content-align: center middle;
}

#identity-info, #provider-status, #system-preview {
    height: auto;
    margin-top: 1;
    padding: 0 1;
}

.section-label {
    color: #ff8a1f;
    text-style: bold;
    margin-top: 1;
}

#workspace-panel {
    width: 1fr;
    border: round #ff8a1f;
    background: #0d0c0a;
    padding: 1 2;
}

#mode-banner {
    height: 1;
    content-align: center middle;
    background: #152018;
    color: #8fcf9b;
    text-style: bold;
    margin-bottom: 0;
}

#mode-banner.demo {
    height: 3;
    background: #3d2408;
    color: #ffc14d;
    border: solid #ff8a1f;
    margin-bottom: 1;
}

#view-title {
    height: 2;
    color: #ff8a1f;
    text-style: bold;
}

#busy-indicator {
    height: 1;
    color: #ffc14d;
    display: none;
}

#content-scroll {
    height: 1fr;
    scrollbar-color: #ff8a1f;
    scrollbar-background: #19150f;
    overflow-y: auto;
}

#content-output {
    height: auto;
    padding: 0 1 1 1;
}

#findings-table, #detail-table {
    display: none;
    height: 1fr;
    background: #0d0c0a;
    color: #e8e5df;
    border: solid #4b4034;
}

#selected-details {
    display: none;
    height: auto;
    max-height: 10;
    min-height: 4;
    padding: 1 1 0 1;
    border-top: solid #4b4034;
    overflow-y: auto;
}

DataTable > .datatable--header {
    background: #3d2408;
    color: #ffc14d;
    text-style: bold;
}

DataTable > .datatable--cursor {
    background: #ff8a1f;
    color: #080706;
    text-style: bold;
}

#activity-panel {
    height: 7;
    min-height: 4;
    border-top: solid #4b4034;
    color: #aaa49b;
    padding: 1;
}

#command-dock {
    height: 6;
    padding: 0 2;
    background: #080706;
}

#command-input {
    height: 3;
    border: round #ff8a1f;
    background: #12100d;
    color: #ffffff;
    padding: 0 1;
}

#command-input:focus {
    border: round #ffc14d;
}

#quick-bar {
    height: 2;
    padding: 0 1;
    color: #908b82;
    content-align: left middle;
}

#key-footer {
    height: 1;
    padding: 0 2;
    background: #19150f;
    color: #908b82;
    content-align: right middle;
}

.risk-critical { color: #ff4b4b; text-style: bold; }
.risk-high { color: #ff8a1f; text-style: bold; }
.risk-medium { color: #ffc14d; }
.risk-low { color: #70a5ff; }
.risk-info { color: #9c9c9c; }
"""
