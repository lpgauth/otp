%% %CopyrightBegin%
%%
%% SPDX-License-Identifier: Apache-2.0
%%
%% Copyright Ericsson AB 2019-2025. All Rights Reserved.
%%
%% Licensed under the Apache License, Version 2.0 (the "License");
%% you may not use this file except in compliance with the License.
%% You may obtain a copy of the License at
%%
%%     http://www.apache.org/licenses/LICENSE-2.0
%%
%% Unless required by applicable law or agreed to in writing, software
%% distributed under the License is distributed on an "AS IS" BASIS,
%% WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
%% See the License for the specific language governing permissions and
%% limitations under the License.
%%
%% %CopyrightEnd%

%%

-module(ssl_socket_SUITE).

-behaviour(ct_suite).

-include("ssl_test_lib.hrl").
-include_lib("common_test/include/ct.hrl").
-include_lib("public_key/include/public_key.hrl").
-include_lib("ssl/src/ssl_api.hrl").
-include_lib("ssl/src/ssl_record.hrl").

%% Callback functions
-export([all/0,
         groups/0,
         init_per_suite/1,
         end_per_suite/1,
         init_per_group/2,
         end_per_group/2,
         init_per_testcase/2,
         end_per_testcase/2]).

%% Testcases
-export([getstat/0,
         getstat/1,
         socket_options/0,
         socket_options/1,
         invalid_inet_get_option/0,
         invalid_inet_get_option/1,
         invalid_inet_get_option_not_list/0,
         invalid_inet_get_option_not_list/1,
         invalid_inet_get_option_improper_list/0,
         invalid_inet_get_option_improper_list/1,
         invalid_inet_set_option/0,
         invalid_inet_set_option/1,
         invalid_inet_set_option_not_list/0,
         invalid_inet_set_option_not_list/1,
         invalid_inet_set_option_improper_list/0,
         invalid_inet_set_option_improper_list/1,
         raw_inet_option/0,
         raw_inet_option/1,
         ktls_handover/0,
         ktls_handover/1,
         ktls_handover_user_data/0,
         ktls_handover_user_data/1,
         ktls_handover_pending_record/0,
         ktls_handover_pending_record/1
        ]).

%% Apply export
-export([socket_options_result/5,
         get_invalid_inet_option/1,
         get_invalid_inet_option_not_list/1,
         get_invalid_inet_option_improper_list/1,
         set_invalid_inet_option/1,
         set_invalid_inet_option_not_list/1,
         set_invalid_inet_option_improper_list/1
        ]).

-define(TIMEOUT, {seconds, 5}).
-define(SLEEP, 500).
%%--------------------------------------------------------------------
%% Common Test interface functions -----------------------------------
%%--------------------------------------------------------------------
all() -> 
    [
     {group, tls},
     {group, dtls},
     {group, transport_socket},
     {group, ktls}
    ].

groups() ->
    [
     {tls,[], socket_tests() ++ raw_inet_opt()},
     {dtls,[], socket_tests()},
     {transport_socket, [], socket_tests() ++ raw_inet_opt()},
     {ktls, [], ktls_tests()}
    ].

socket_tests() ->
    [
     getstat,
     socket_options,
     invalid_inet_get_option,
     invalid_inet_get_option_not_list,
     invalid_inet_get_option_improper_list,
     invalid_inet_set_option,
     invalid_inet_set_option_not_list,
     invalid_inet_set_option_improper_list
    ].

raw_inet_opt() ->
    [
     raw_inet_option
    ].

ktls_tests() ->
    [
     ktls_handover,
     ktls_handover_user_data,
     ktls_handover_pending_record
    ].

init_per_suite(Config0) ->
    catch application:stop(crypto),
    try application:start(crypto) of
	ok ->
	    ssl_test_lib:clean_start(),
	    ssl_test_lib:make_rsa_cert(Config0)
    catch _:_ ->
	    {skip, "Crypto did not start"}
    end.

end_per_suite(_Config) ->
    ssl:stop(),
    application:unload(ssl),
    application:stop(crypto).

init_per_group(dtls, Config) ->
    [{group_opts, [{protocol, dtls}]} | proplists:delete(group_opts, Config)];
init_per_group(tls, Config) ->
    [{group_opts, [{protocol, tls}]} | proplists:delete(group_opts, Config)];
init_per_group(transport_socket, Config) ->
    [{group_opts, [{protocol, tls}, {cb_info, tls_socket_tcp:cb_info()}]}| Config];
init_per_group(ktls, Config) ->
    [{group_opts, [{protocol, tls}, {cb_info, tls_socket_tcp:cb_info()}]} |
     proplists:delete(group_opts, Config)].

end_per_group(_GroupName, Config) ->
    Config.

init_per_testcase(raw_inet_option, Config) ->
    ct:timetrap(?TIMEOUT),
    case os:type() of
        {unix,linux} ->
            Config;
        _ ->
            {skip, "Raw options are platform-specific"}
    end;
init_per_testcase(ktls_handover, Config) ->
    ct:timetrap(?TIMEOUT),
    case ktls_available() of
        true ->
            Config;
        false ->
            {skip, "kTLS is not available"}
    end;
init_per_testcase(_TestCase, Config) ->
    ct:timetrap(?TIMEOUT),
    Config.

end_per_testcase(_TestCase, Config) ->     
    Config.

%%--------------------------------------------------------------------
%% Test Cases --------------------------------------------------------
%%--------------------------------------------------------------------

getstat() ->
    [{doc,"Test API function getstat/2"}].

getstat(Config) when is_list(Config) ->
    ClientOpts = ssl_test_lib:ssl_options(client_rsa_opts, Config),
    ServerOpts = ssl_test_lib:ssl_options(server_rsa_opts, Config),
    {ClientNode, ServerNode, Hostname} = ssl_test_lib:run_where(Config),
    Server1 =
        ssl_test_lib:start_server([{node, ServerNode}, {port, 0},
                                   {from, self()},
                                   {mfa, {ssl_test_lib, send_recv_result, []}},
                                   {options,  [{active, false} | ServerOpts]}]),
    Port1 = ssl_test_lib:inet_port(Server1),
    Server2 =
        ssl_test_lib:start_server([{node, ServerNode}, {port, 0},
                                   {from, self()},
                                   {mfa, {ssl_test_lib, send_recv_result, []}},
                                   {options,  [{active, false} | ServerOpts]}]),
    Port2 = ssl_test_lib:inet_port(Server2),
    {ok, ActiveC} = rpc:call(ClientNode, ssl, connect,
                          [Hostname,Port1,[{active, once}|ClientOpts]]),
    {ok, PassiveC} = rpc:call(ClientNode, ssl, connect,
                          [Hostname,Port2,[{active, false}|ClientOpts]]),

    ?CT_LOG("Servers ~p, ~p ~n", [Server1, Server2]),

    %% We only check that the values are non-zero initially
    %% (due to the handshake), and that sending more changes the values.

    %% Passive socket.

    {ok, InitialStats} = ssl:getstat(PassiveC),
    ?CT_LOG("InitialStats  ~p~n", [InitialStats]),
    [true] = lists:usort([0 =/= proplists:get_value(Name, InitialStats)
        || Name <- [recv_cnt, recv_oct, recv_avg, recv_max, send_cnt, send_oct, send_avg, send_max]]),

    ok = ssl:send(PassiveC, "Hello world"),
    wait_for_send(PassiveC),
    {ok, SStats} = ssl:getstat(PassiveC, [send_cnt, send_oct]),
    ?CT_LOG("SStats  ~p~n", [SStats]),
    [true] = lists:usort([proplists:get_value(Name, SStats) =/= proplists:get_value(Name, InitialStats)
        || Name <- [send_cnt, send_oct]]),

    %% Active socket.

    {ok, InitialAStats} = ssl:getstat(ActiveC),
    ?CT_LOG("InitialAStats  ~p~n", [InitialAStats]),
    [true] = lists:usort([0 =/= proplists:get_value(Name, InitialAStats)
        || Name <- [recv_cnt, recv_oct, recv_avg, recv_max, send_cnt, send_oct, send_avg, send_max]]),

    _ = receive
        {ssl, ActiveC, _} ->
            ok
    after
        ?SLEEP ->
            exit(timeout)
    end,

    ok = ssl:send(ActiveC, "Hello world"),
    wait_for_send(ActiveC),
    {ok, ASStats} = ssl:getstat(ActiveC, [send_cnt, send_oct]),
    ?CT_LOG("ASStats  ~p~n", [ASStats]),
    [true] = lists:usort([proplists:get_value(Name, ASStats) =/= proplists:get_value(Name, InitialAStats)
        || Name <- [send_cnt, send_oct]]),

    ok.
%%--------------------------------------------------------------------
socket_options() ->
    [{doc,"Test API function getopts/2 and setopts/2"}].

socket_options(Config) when is_list(Config) -> 
    ClientOpts = ssl_test_lib:ssl_options(client_rsa_opts, Config),
    ServerOpts = ssl_test_lib:ssl_options(server_rsa_opts, Config),
    {ClientNode, ServerNode, Hostname} = ssl_test_lib:run_where(Config),
    Values = [{mode, list}, {active, true}],    
    %% Shall be the reverse order of Values! 
    Options = [active, mode],
    
    NewValues = [{mode, binary}, {active, once}],
    %% Shall be the reverse order of NewValues! 
    NewOptions = [active, mode],
    
    Server = ssl_test_lib:start_server([{node, ServerNode}, {port, 0}, 
					{from, self()}, 
			   {mfa, {?MODULE, socket_options_result, 
				  [Options, Values, NewOptions, NewValues]}},
			   {options, ServerOpts}]),
    Port = ssl_test_lib:inet_port(Server),
    Client = ssl_test_lib:start_client([{node, ClientNode}, {port, Port}, 
					{host, Hostname},
			   {from, self()}, 
			   {mfa, {?MODULE, socket_options_result, 
				  [Options, Values, NewOptions, NewValues]}},
			   {options, ClientOpts}]),
    
    ssl_test_lib:check_result(Server, ok, Client, ok),

    ssl_test_lib:close(Server),
    
    {ok, Listen} = ssl:listen(0, ServerOpts),
    {ok,[{mode,list}]} = ssl:getopts(Listen, [mode]),
    ok = ssl:setopts(Listen, [{mode, binary}]),
    {ok,[{mode, binary}]} = ssl:getopts(Listen, [mode]),
    {ok,[{recbuf, _}]} = ssl:getopts(Listen, [recbuf]),
    ssl:close(Listen).

%%--------------------------------------------------------------------
raw_inet_option() ->
    [{doc,"Ensure that a single 'raw' option is passed to ssl:listen correctly."}].

raw_inet_option(Config) when is_list(Config) ->
    % 'raw' option values are platform-specific; these are the Linux values:
    IpProtoTcp = 6,
    % Use TCP_KEEPIDLE, because (e.g.) TCP_MAXSEG can't be read back reliably.
    TcpKeepIdle = 4,
    KeepAliveTimeSecs = 55,
    LOptions = [{raw, IpProtoTcp, TcpKeepIdle, <<KeepAliveTimeSecs:32/native>>}],
    {ok, LSocket} = ssl:listen(0, LOptions),
    % Per http://www.erlang.org/doc/man/inet.html#getopts-2, we have to specify
    % exactly which raw option we want, and the size of the buffer.
    {ok, [{raw, IpProtoTcp, TcpKeepIdle, <<KeepAliveTimeSecs:32/native>>}]} = 
        ssl:getopts(LSocket, [{raw, IpProtoTcp, TcpKeepIdle, 4}]).

%%--------------------------------------------------------------------

invalid_inet_get_option() ->
    [{doc,"Test handling of invalid inet options in getopts"}].

invalid_inet_get_option(Config) when is_list(Config) ->
    ClientOpts = ssl_test_lib:ssl_options(client_rsa_opts, Config),
    ServerOpts = ssl_test_lib:ssl_options(server_rsa_opts, Config),
    {ClientNode, ServerNode, Hostname} = ssl_test_lib:run_where(Config),
    Server = ssl_test_lib:start_server([{node, ServerNode}, {port, 0},
					{from, self()},
			   {mfa, {?MODULE, get_invalid_inet_option, []}},
			   {options, ServerOpts}]),
    Port = ssl_test_lib:inet_port(Server),
    Client = ssl_test_lib:start_client([{node, ClientNode}, {port, Port},
					{host, Hostname},
			   {from, self()},
			   {mfa, {ssl_test_lib, no_result, []}},
			   {options, ClientOpts}]),

    ?CT_LOG("Client ~p  Server ~p ~n", [Client, Server]),

    ssl_test_lib:check_result(Server, ok),
    ssl_test_lib:close(Server),
    ssl_test_lib:close(Client).

%%--------------------------------------------------------------------
invalid_inet_get_option_not_list() ->
    [{doc,"Test handling of invalid type in getopts"}].

invalid_inet_get_option_not_list(Config) when is_list(Config) ->
    ClientOpts = ssl_test_lib:ssl_options(client_rsa_opts, Config),
    ServerOpts = ssl_test_lib:ssl_options(server_rsa_opts, Config),
    {ClientNode, ServerNode, Hostname} = ssl_test_lib:run_where(Config),
    Server = ssl_test_lib:start_server([{node, ServerNode}, {port, 0},
					{from, self()},
			   {mfa, {?MODULE, get_invalid_inet_option_not_list, []}},
			   {options, ServerOpts}]),
    Port = ssl_test_lib:inet_port(Server),
    Client = ssl_test_lib:start_client([{node, ClientNode}, {port, Port},
					{host, Hostname},
			   {from, self()},
			   {mfa, {ssl_test_lib, no_result, []}},
			   {options, ClientOpts}]),

    ?CT_LOG("Client ~p  Server ~p ~n", [Client, Server]),
    
    ssl_test_lib:check_result(Server, ok),
    ssl_test_lib:close(Server),
    ssl_test_lib:close(Client).

%%--------------------------------------------------------------------
invalid_inet_get_option_improper_list() ->
    [{doc,"Test handling of invalid type in getopts"}].

invalid_inet_get_option_improper_list(Config) when is_list(Config) ->
    ClientOpts = ssl_test_lib:ssl_options(client_rsa_opts, Config),
    ServerOpts = ssl_test_lib:ssl_options(server_rsa_opts, Config),
    {ClientNode, ServerNode, Hostname} = ssl_test_lib:run_where(Config),
    Server = ssl_test_lib:start_server([{node, ServerNode}, {port, 0},
					{from, self()},
			   {mfa, {?MODULE, get_invalid_inet_option_improper_list, []}},
			   {options, ServerOpts}]),
    Port = ssl_test_lib:inet_port(Server),
    Client = ssl_test_lib:start_client([{node, ClientNode}, {port, Port},
					{host, Hostname},
			   {from, self()},
			   {mfa, {ssl_test_lib, no_result, []}},
			   {options, ClientOpts}]),

    ?CT_LOG("Client ~p  Server ~p ~n", [Client, Server]),

    ssl_test_lib:check_result(Server, ok),
    ssl_test_lib:close(Server),
    ssl_test_lib:close(Client).

%%--------------------------------------------------------------------
invalid_inet_set_option() ->
    [{doc,"Test handling of invalid inet options in setopts"}].

invalid_inet_set_option(Config) when is_list(Config) ->
    ClientOpts = ssl_test_lib:ssl_options(client_rsa_opts, Config),
    ServerOpts = ssl_test_lib:ssl_options(server_rsa_opts, Config),
    {ClientNode, ServerNode, Hostname} = ssl_test_lib:run_where(Config),
    Server = ssl_test_lib:start_server([{node, ServerNode}, {port, 0},
					{from, self()},
			   {mfa, {?MODULE, set_invalid_inet_option, []}},
			   {options, ServerOpts}]),
    Port = ssl_test_lib:inet_port(Server),
    Client = ssl_test_lib:start_client([{node, ClientNode}, {port, Port},
					{host, Hostname},
			   {from, self()},
			   {mfa, {ssl_test_lib, no_result, []}},
			   {options, ClientOpts}]),

    ?CT_LOG("Client ~p  Server ~p ~n", [Client, Server]),

    ssl_test_lib:check_result(Server, ok),
    ssl_test_lib:close(Server),
    ssl_test_lib:close(Client).

%%--------------------------------------------------------------------
invalid_inet_set_option_not_list() ->
    [{doc,"Test handling of invalid type in setopts"}].

invalid_inet_set_option_not_list(Config) when is_list(Config) ->
    ClientOpts = ssl_test_lib:ssl_options(client_rsa_opts, Config),
    ServerOpts = ssl_test_lib:ssl_options(server_rsa_opts, Config),
    {ClientNode, ServerNode, Hostname} = ssl_test_lib:run_where(Config),
    Server = ssl_test_lib:start_server([{node, ServerNode}, {port, 0},
					{from, self()},
			   {mfa, {?MODULE, set_invalid_inet_option_not_list, []}},
			   {options, ServerOpts}]),
    Port = ssl_test_lib:inet_port(Server),
    Client = ssl_test_lib:start_client([{node, ClientNode}, {port, Port},
					{host, Hostname},
			   {from, self()},
			   {mfa, {ssl_test_lib, no_result, []}},
			   {options, ClientOpts}]),

    ?CT_LOG("Client ~p  Server ~p ~n", [Client, Server]),

    ssl_test_lib:check_result(Server, ok),
    ssl_test_lib:close(Server),
    ssl_test_lib:close(Client).

%%--------------------------------------------------------------------
invalid_inet_set_option_improper_list() ->
    [{doc,"Test handling of invalid type in setopts"}].

invalid_inet_set_option_improper_list(Config) when is_list(Config) ->
    ClientOpts = ssl_test_lib:ssl_options(client_rsa_opts, Config),
    ServerOpts = ssl_test_lib:ssl_options(server_rsa_opts, Config),
    {ClientNode, ServerNode, Hostname} = ssl_test_lib:run_where(Config),
    Server = ssl_test_lib:start_server([{node, ServerNode}, {port, 0},
					{from, self()},
			   {mfa, {?MODULE, set_invalid_inet_option_improper_list, []}},
			   {options, ServerOpts}]),
    Port = ssl_test_lib:inet_port(Server),
    Client = ssl_test_lib:start_client([{node, ClientNode}, {port, Port},
					{host, Hostname},
			   {from, self()},
			   {mfa, {ssl_test_lib, no_result, []}},
			   {options, ClientOpts}]),

    ?CT_LOG("Client ~p  Server ~p ~n", [Client, Server]),

    ssl_test_lib:check_result(Server, ok),
    ssl_test_lib:close(Server),
    ssl_test_lib:close(Client).


%%--------------------------------------------------------------------
%% Callback functions ------------------------------------------------
%%--------------------------------------------------------------------
socket_options_result(Socket, Options, DefaultValues, NewOptions, NewValues) ->
    %% Test get/set emulated opts
    {ok, DefaultValues} = ssl:getopts(Socket, Options), 
    ssl:setopts(Socket, NewValues),
    {ok, NewValues} = ssl:getopts(Socket, NewOptions),
    %% Test get/set inet opts
    {ok,[{reuseaddr, _}]} = ssl:getopts(Socket, [reuseaddr]),  
    {ok, All} = ssl:getopts(Socket, []),
    ?CT_LOG("All opts ~p~n", [All]),
    ok.

get_invalid_inet_option(Socket) ->
    {error, {options, {socket_options, foo, _}}} = ssl:getopts(Socket, [foo]),
    ok.

get_invalid_inet_option_not_list(Socket) ->
    {error, {options, {socket_options, some_invalid_atom_here}}}
        = ssl:getopts(Socket, some_invalid_atom_here),
     ok.

get_invalid_inet_option_improper_list(Socket) ->
    {error, {options, {socket_options, foo,_}}} = ssl:getopts(Socket, [packet | foo]),
    ok.

set_invalid_inet_option(Socket) ->
    {error, {options, {socket_options, {packet, foo}}}} = ssl:setopts(Socket, [{packet, foo}]),
    {error, {options, {socket_options, {header, foo}}}} = ssl:setopts(Socket, [{header, foo}]),
    {error, {options, {socket_options, {active, foo}}}} = ssl:setopts(Socket, [{active, foo}]),
    {error, {options, {socket_options, {mode, foo}}}}   = ssl:setopts(Socket, [{mode, foo}]),
    ok.

set_invalid_inet_option_not_list(Socket) ->
    {error, {options, {not_a_proplist, some_invalid_atom_here}}}
	= ssl:setopts(Socket, some_invalid_atom_here),
    ok.

set_invalid_inet_option_improper_list(Socket) ->
    {error, {options, {not_a_proplist, [{packet, 0} | {foo, 2}]}}} =
	ssl:setopts(Socket, [{packet, 0} | {foo, 2}]),
    ok.

wait_for_send(Socket) ->
    %% Make sure TLS process processed send message event
    _ = ssl:connection_information(Socket).

%%--------------------------------------------------------------------
ktls_handover() ->
    [{doc,"Hand over socket NIF sockets to kTLS and exchange data in the kernel"}].

ktls_handover(Config) when is_list(Config) ->
    {Server, Client} = connected_pair(Config, ktls_opts()),
    ServerSocket = set_ktls(Server),
    ClientSocket = set_ktls(Client),
    ok = socket:send(ClientSocket, <<"client">>),
    {ok, <<"client">>} = socket:recv(ServerSocket, 6, 5000),
    ok = socket:send(ServerSocket, <<"server">>),
    {ok, <<"server">>} = socket:recv(ClientSocket, 6, 5000),
    ok = socket:close(ServerSocket),
    ok = socket:close(ClientSocket).

%%--------------------------------------------------------------------
ktls_handover_user_data() ->
    [{doc,"ktls_handover returns application data that was read and decrypted "
      "with the end of the handshake"}].

ktls_handover_user_data(Config) when is_list(Config) ->
    {{ok, #{socket := Socket, user_data := <<"early">>}}, _} =
        ktls_handover_after_finished(Config, whole),
    ok = socket:close(Socket).

%%--------------------------------------------------------------------
ktls_handover_pending_record() ->
    [{doc,"ktls_handover refuses to hand over a socket from which part of a "
      "record was read, and stops the connection"}].

ktls_handover_pending_record(Config) when is_list(Config) ->
    {{error, ktls_pending_record}, Pid} =
        ktls_handover_after_finished(Config, half),
    Ref = monitor(process, Pid),
    receive
        {'DOWN', Ref, process, Pid, _} -> ok
    after 5000 ->
            ct:fail(connection_not_stopped)
    end.

%%--------------------------------------------------------------------
%% Both ends of a TLS connection, owned by the calling process, passive and
%% in binary mode.
connected_pair(Config) ->
    connected_pair(Config, []).

connected_pair(Config, ExtraOpts) ->
    ClientOpts = ssl_test_lib:ssl_options(client_rsa_opts, Config),
    ServerOpts = ssl_test_lib:ssl_options(server_rsa_opts, Config),
    GroupOpts = proplists:get_value(group_opts, Config, []),
    {_ClientNode, _ServerNode, Hostname} = ssl_test_lib:run_where(Config),
    Common = ExtraOpts ++ [{active, false}, {mode, binary} | GroupOpts],
    {ok, Listen} = ssl:listen(0, Common ++ ServerOpts),
    {ok, {_, Port}} = ssl:sockname(Listen),
    Self = self(),
    _Connector = spawn_link(
                   fun() ->
                           {ok, C} = ssl:connect(Hostname, Port, Common ++ ClientOpts, 10000),
                           ok = ssl:controlling_process(C, Self),
                           Self ! {client_socket, C}
                   end),
    {ok, Accepted} = ssl:transport_accept(Listen, 10000),
    {ok, Server} = ssl:handshake(Accepted, 10000),
    Client = receive
                 {client_socket, C} -> C
             after 10000 ->
                     exit(client_connect_timeout)
             end,
    ok = ssl:close(Listen),
    {Server, Client}.

ktls_opts() ->
    [{ktls, true}, {versions, ['tlsv1.3']},
     {ciphers, [#{key_exchange => any, cipher => aes_256_gcm,
                  mac => aead, prf => sha384}]}].

ktls_available() ->
    {ok, Listen} = gen_tcp:listen(0, [{active, false}]),
    {ok, Port} = inet:port(Listen),
    {ok, Client} = gen_tcp:connect({127,0,0,1}, Port, [{active, false}]),
    {ok, Server} = gen_tcp:accept(Listen),
    try
        maybe
            {ok, OS} ?= ssl_test_lib:ktls_os(),
            ok ?= ssl_test_lib:ktls_set_ulp(Client, OS),
            ok ?= ssl_test_lib:ktls_set_cipher(Client, OS, tx, 11)
        end
    of
        ok -> true;
        _ -> false
    after
        _ = gen_tcp:close(Server),
        _ = gen_tcp:close(Client),
        _ = gen_tcp:close(Listen)
    end.

set_ktls(#sslsocket{connection_handler = Pid}) ->
    {ok, #{socket := Socket, user_data := <<>>} = Info} =
        ssl_gen_statem:ktls_handover(Pid),
    ok = inet_tls_dist:set_ktls(
           Info#{setopt_fun => fun socket:setopt_native/3,
                 getopt_fun => fun socket:getopt_native/3}),
    Socket.

%% A kTLS server behind a relay that holds back the client Finished and
%% writes it together with all or half of the first application data
%% record, so the server reads past the end of the handshake.
ktls_handover_after_finished(Config, Cut) ->
    ClientOpts = ssl_test_lib:ssl_options(client_rsa_opts, Config),
    ServerOpts = ssl_test_lib:ssl_options(server_rsa_opts, Config),
    {_ClientNode, _ServerNode, Hostname} = ssl_test_lib:run_where(Config),
    Common = [{versions, ['tlsv1.3']}, {active, false}, {mode, binary}],
    {ok, Listen} = ssl:listen(0, [{cb_info, tls_socket_tcp:cb_info()}, {ktls, true} |
                                  Common ++ ServerOpts]),
    {ok, {_, Port}} = ssl:sockname(Listen),
    {ok, RelayListen} = gen_tcp:listen(0, [binary, {active, false}]),
    {ok, RelayPort} = inet:port(RelayListen),
    Relay = spawn_link(fun() -> ktls_relay(RelayListen, Port, Cut) end),
    Self = self(),
    Client = spawn_link(
               fun() ->
                       {ok, C} = ssl:connect(Hostname, RelayPort,
                                             Common ++ ClientOpts, 10000),
                       ok = ssl:send(C, <<"early">>),
                       Self ! client_sent,
                       receive stop -> ok end
               end),
    {ok, Accepted} = ssl:transport_accept(Listen, 10000),
    {ok, #sslsocket{connection_handler = Pid}} = ssl:handshake(Accepted, 10000),
    receive client_sent -> ok end,
    Result = ssl_gen_statem:ktls_handover(Pid),
    [begin unlink(P), exit(P, kill) end || P <- [Relay, Client]],
    ok = ssl:close(Listen),
    ok = gen_tcp:close(RelayListen),
    {Result, Pid}.

ktls_relay(Listen, Port, Cut) ->
    {ok, Client} = gen_tcp:accept(Listen),
    {ok, Server} = gen_tcp:connect({127,0,0,1}, Port,
                                   [binary, {active, false}, {nodelay, true}]),
    _ = spawn_link(fun() -> ktls_relay_pump(Server, Client) end),
    ktls_relay_hold(Client, Server, <<>>, undefined, Cut).

ktls_relay_pump(From, To) ->
    case gen_tcp:recv(From, 0) of
        {ok, Data} ->
            ok = gen_tcp:send(To, Data),
            ktls_relay_pump(From, To);
        {error, _} ->
            ok
    end.

ktls_relay_hold(Client, Server,
                <<Type, _:16, Len:16, _:Len/binary, Rest/binary>> = Buffer,
                Finished, Cut) ->
    Size = 5 + Len,
    <<Record:Size/binary, _/binary>> = Buffer,
    case {Type, Finished} of
        {?APPLICATION_DATA, undefined} ->
            ktls_relay_hold(Client, Server, Rest, Record, Cut);
        {?APPLICATION_DATA, _} ->
            Data = case Cut of
                       whole -> Record;
                       half -> binary:part(Record, 0, Size div 2)
                   end,
            ok = gen_tcp:send(Server, [Finished, Data]),
            receive stop -> ok end;
        _ ->
            ok = gen_tcp:send(Server, Record),
            ktls_relay_hold(Client, Server, Rest, Finished, Cut)
    end;
ktls_relay_hold(Client, Server, Buffer, Finished, Cut) ->
    {ok, Data} = gen_tcp:recv(Client, 0),
    ktls_relay_hold(Client, Server, <<Buffer/binary, Data/binary>>, Finished, Cut).
