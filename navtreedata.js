/*
 @licstart  The following is the entire license notice for the JavaScript code in this file.

 The MIT License (MIT)

 Copyright (C) 1997-2020 by Dimitri van Heesch

 Permission is hereby granted, free of charge, to any person obtaining a copy of this software
 and associated documentation files (the "Software"), to deal in the Software without restriction,
 including without limitation the rights to use, copy, modify, merge, publish, distribute,
 sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is
 furnished to do so, subject to the following conditions:

 The above copyright notice and this permission notice shall be included in all copies or
 substantial portions of the Software.

 THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING
 BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
 NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM,
 DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

 @licend  The above is the entire license notice for the JavaScript code in this file
*/
var NAVTREE =
[
  [ "Кэширующий DNS-сервер", "index.html", [
    [ "internal/resolver/cache.go", "internal_resolver_cache_go.html", [
      [ "cached", "internal_resolver_cache_go.html#internal_resolver_cache_go_cached", null ],
      [ "readRecord", "internal_resolver_cache_go.html#internal_resolver_cache_go_readRecord", null ],
      [ "covers", "internal_resolver_cache_go.html#internal_resolver_cache_go_covers", null ],
      [ "boundedTTL", "internal_resolver_cache_go.html#internal_resolver_cache_go_boundedTTL", null ],
      [ "remember", "internal_resolver_cache_go.html#internal_resolver_cache_go_remember", null ],
      [ "store", "internal_resolver_cache_go.html#internal_resolver_cache_go_store", null ],
      [ "Исходный текст", "internal_resolver_cache_go.html#internal_resolver_cache_go_source", null ]
    ] ],
    [ "internal/resolver/resolver.go", "internal_resolver_resolver_go.html", [
      [ "New", "internal_resolver_resolver_go.html#internal_resolver_resolver_go_New", null ],
      [ "Clear", "internal_resolver_resolver_go.html#internal_resolver_resolver_go_Clear", null ],
      [ "String", "internal_resolver_resolver_go.html#internal_resolver_resolver_go_String", null ],
      [ "Stats", "internal_resolver_resolver_go.html#internal_resolver_resolver_go_Stats", null ],
      [ "supported", "internal_resolver_resolver_go.html#internal_resolver_resolver_go_supported", null ],
      [ "foldASCII", "internal_resolver_resolver_go.html#internal_resolver_resolver_go_foldASCII", null ],
      [ "keyFor", "internal_resolver_resolver_go.html#internal_resolver_resolver_go_keyFor", null ],
      [ "response", "internal_resolver_resolver_go.html#internal_resolver_resolver_go_response", null ],
      [ "Handle", "internal_resolver_resolver_go.html#internal_resolver_resolver_go_Handle", null ],
      [ "HandleWithSource", "internal_resolver_resolver_go.html#internal_resolver_resolver_go_HandleWithSource", null ],
      [ "fetch", "internal_resolver_resolver_go.html#internal_resolver_resolver_go_fetch", null ],
      [ "relatedAnswers", "internal_resolver_resolver_go.html#internal_resolver_resolver_go_relatedAnswers", null ],
      [ "Исходный текст", "internal_resolver_resolver_go.html#internal_resolver_resolver_go_source", null ]
    ] ],
    [ "cmd/dnsserver/gui.go", "cmd_dnsserver_gui_go.html", [
      [ "serveGUI", "cmd_dnsserver_gui_go.html#cmd_dnsserver_gui_go_serveGUI", null ],
      [ "guiHandler", "cmd_dnsserver_gui_go.html#cmd_dnsserver_gui_go_guiHandler", null ],
      [ "Исходный текст", "cmd_dnsserver_gui_go.html#cmd_dnsserver_gui_go_source", null ]
    ] ],
    [ "cmd/dnsserver/main.go", "cmd_dnsserver_main_go.html", [
      [ "run", "cmd_dnsserver_main_go.html#cmd_dnsserver_main_go_run", null ],
      [ "main", "cmd_dnsserver_main_go.html#cmd_dnsserver_main_go_main", null ],
      [ "Исходный текст", "cmd_dnsserver_main_go.html#cmd_dnsserver_main_go_source", null ]
    ] ],
    [ "cmd/dnsserver/panel.go", "cmd_dnsserver_panel_go.html", [
      [ "dashboard", "cmd_dnsserver_panel_go.html#cmd_dnsserver_panel_go_dashboard", null ],
      [ "queryPanel", "cmd_dnsserver_panel_go.html#cmd_dnsserver_panel_go_queryPanel", null ],
      [ "ownerKey", "cmd_dnsserver_panel_go.html#cmd_dnsserver_panel_go_ownerKey", null ],
      [ "formatAnswer", "cmd_dnsserver_panel_go.html#cmd_dnsserver_panel_go_formatAnswer", null ],
      [ "Исходный текст", "cmd_dnsserver_panel_go.html#cmd_dnsserver_panel_go_source", null ]
    ] ],
    [ "cmd/dnsserver/service.go", "cmd_dnsserver_service_go.html", [
      [ "parseACL", "cmd_dnsserver_service_go.html#cmd_dnsserver_service_go_parseACL", null ],
      [ "String", "cmd_dnsserver_service_go.html#cmd_dnsserver_service_go_String", null ],
      [ "openServer", "cmd_dnsserver_service_go.html#cmd_dnsserver_service_go_openServer", null ],
      [ "allowed", "cmd_dnsserver_service_go.html#cmd_dnsserver_service_go_allowed", null ],
      [ "budget", "cmd_dnsserver_service_go.html#cmd_dnsserver_service_go_budget", null ],
      [ "enter", "cmd_dnsserver_service_go.html#cmd_dnsserver_service_go_enter", null ],
      [ "serve", "cmd_dnsserver_service_go.html#cmd_dnsserver_service_go_serve", null ],
      [ "readUDP", "cmd_dnsserver_service_go.html#cmd_dnsserver_service_go_readUDP", null ],
      [ "udpReply", "cmd_dnsserver_service_go.html#cmd_dnsserver_service_go_udpReply", null ],
      [ "readTCP", "cmd_dnsserver_service_go.html#cmd_dnsserver_service_go_readTCP", null ],
      [ "handle", "cmd_dnsserver_service_go.html#cmd_dnsserver_service_go_handle", null ],
      [ "Исходный текст", "cmd_dnsserver_service_go.html#cmd_dnsserver_service_go_source", null ]
    ] ],
    [ "cmd/dnsclient/main.go", "cmd_dnsclient_main_go.html", [
      [ "exchange", "cmd_dnsclient_main_go.html#cmd_dnsclient_main_go_exchange", null ],
      [ "run", "cmd_dnsclient_main_go.html#cmd_dnsclient_main_go_run", null ],
      [ "main", "cmd_dnsclient_main_go.html#cmd_dnsclient_main_go_main", null ],
      [ "Исходный текст", "cmd_dnsclient_main_go.html#cmd_dnsclient_main_go_source", null ]
    ] ],
    [ "cmd/dnsdemo/main.go", "cmd_dnsdemo_main_go.html", [
      [ "exchange", "cmd_dnsdemo_main_go.html#cmd_dnsdemo_main_go_exchange", null ],
      [ "listen", "cmd_dnsdemo_main_go.html#cmd_dnsdemo_main_go_listen", null ],
      [ "reply", "cmd_dnsdemo_main_go.html#cmd_dnsdemo_main_go_reply", null ],
      [ "query", "cmd_dnsdemo_main_go.html#cmd_dnsdemo_main_go_query", null ],
      [ "lookup", "cmd_dnsdemo_main_go.html#cmd_dnsdemo_main_go_lookup", null ],
      [ "run", "cmd_dnsdemo_main_go.html#cmd_dnsdemo_main_go_run", null ],
      [ "main", "cmd_dnsdemo_main_go.html#cmd_dnsdemo_main_go_main", null ],
      [ "Исходный текст", "cmd_dnsdemo_main_go.html#cmd_dnsdemo_main_go_source", null ]
    ] ]
  ] ]
];

var NAVTREEINDEX =
[
"cmd_dnsclient_main_go.html"
];

var SYNCONMSG = 'нажмите на выключить для синхронизации панелей';
var SYNCOFFMSG = 'нажмите на включить для синхронизации панелей';