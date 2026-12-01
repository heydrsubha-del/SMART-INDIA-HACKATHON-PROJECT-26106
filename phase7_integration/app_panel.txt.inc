            # Phase 7: Common Operator Detection. Display-only over result["operator_detection"] (computed once by analyzer.py);
            # no detection, database or network call happens here. Fail-soft: a panel error never breaks the dossier.
            try:
                _num_head(8, "Common Operator Detection", "#a78bfa",
                          "Behavioural similarity across your own scans \u00b7 not attribution, never changes the score")
                def _opd_table(_df):
                    _render_polished_table(tone="#a78bfa", df=_df)
                def _opd_graph(_g):
                    st.plotly_chart(_render_correlation_figure(_g, height=420), width="stretch", key="opd_graph_" + str(sel_hash)[:16])
                operator_detection_ui.render(st, sel_res, key="opd_" + str(sel_hash)[:16], table=_opd_table, draw_graph=_opd_graph,
                                             session_store=st.session_state)
            except Exception:
                st.caption("The common operator panel could not be displayed for this message.")

