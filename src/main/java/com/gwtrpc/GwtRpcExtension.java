package com.gwtrpc;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.extension.ExtensionUnloadingHandler;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.http.message.HttpRequestResponse;

import javax.swing.*;
import java.awt.Component;
import java.util.ArrayList;
import java.util.List;

public class GwtRpcExtension implements BurpExtension {

    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("GWT-RPC Tools");

        GwtRpcProxyTab    proxyTab    = new GwtRpcProxyTab(api);
        GwtRpcIntruderTab intruderTab = new GwtRpcIntruderTab(api);
        GwtRpcRepeaterTab repeaterTab = new GwtRpcRepeaterTab(api);
        GwtRpcAnalyzerTab analyzerTab = new GwtRpcAnalyzerTab(api);

        proxyTab.setIntruderTab(intruderTab);
        proxyTab.setRepeaterTab(repeaterTab);
        analyzerTab.setRepeaterTab(repeaterTab);
        analyzerTab.setIntruderTab(intruderTab);

        api.http().registerHttpHandler(proxyTab);
        api.proxy().registerResponseHandler(analyzerTab);  // cache.js
        api.proxy().registerRequestHandler(analyzerTab);   // RPC Map (live traffic)

        JTabbedPane mainPane = new JTabbedPane();
        mainPane.addTab("Proxy",    proxyTab.getUiComponent());
        mainPane.addTab("Intruder", intruderTab.getUiComponent());
        mainPane.addTab("Repeater", repeaterTab.getUiComponent());
        mainPane.addTab("Analyzer", analyzerTab.getUiComponent());

        api.userInterface().registerContextMenuItemsProvider(new ContextMenuItemsProvider() {
            @Override
            public List<Component> provideMenuItems(ContextMenuEvent event) {
                // Only offer these entries where a GWT-RPC request actually
                // makes sense to inspect further: Proxy history, Target site
                // map, and our own Repeater/Intruder (re-sending from a
                // request already open there). Without this guard the items
                // can appear in tools such as Scanner or Logger, where the
                // click behaviour (loadRequest + switch tab) is not meaningful.
                if (!event.isFromTool(ToolType.PROXY, ToolType.TARGET,
                                       ToolType.REPEATER, ToolType.INTRUDER)) {
                    return List.of();
                }

                List<HttpRequestResponse> selected = event.selectedRequestResponses();
                if (selected == null || selected.isEmpty()) return List.of();
                HttpRequestResponse rr = selected.get(0);

                List<Component> items = new ArrayList<>();

                JMenuItem sendRepeater = new JMenuItem("Send to GWT-RPC Repeater");
                sendRepeater.addActionListener(e -> {
                    repeaterTab.loadRequest(rr);
                    mainPane.setSelectedIndex(2);
                    api.userInterface().swingUtils().suiteFrame().toFront();
                });

                JMenuItem sendIntruder = new JMenuItem("Send to GWT-RPC Intruder");
                sendIntruder.addActionListener(e -> {
                    intruderTab.loadRequest(rr);
                    mainPane.setSelectedIndex(1);
                    api.userInterface().swingUtils().suiteFrame().toFront();
                });

                items.add(sendRepeater);
                items.add(sendIntruder);
                return items;
            }
        });

        api.userInterface().registerSuiteTab("GWT-RPC", mainPane);

        // Clean shutdown: stop every running attack's executor and close its
        // window so nothing keeps sending requests or touching UI after unload.
        api.extension().registerUnloadingHandler(new ExtensionUnloadingHandler() {
            @Override
            public void extensionUnloaded() {
                for (GwtRpcAttackWindow window : intruderTab.getAllWindows()) {
                    window.stopAttack();
                    window.dispose();
                }
                api.logging().logToOutput("GWT-RPC Tools unloaded — all attacks stopped.");
            }
        });

        api.logging().logToOutput("GWT-RPC Tools loaded.");
    }
}

