# Public side of the demo host. nginx takes the visitor's connection and passes the whole request to the
# front-end service on loopback, with the visitor's address and port as headers (the service joins them to
# the packets it captured). Setting a header here replaces any copy a visitor sends.
server {
%{ for p in ports ~}
    listen ${p};
%{ endfor ~}
    server_tokens off;
    client_max_body_size 1m;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_set_header Host $host;
        proxy_set_header X-Frontend-Client-IP $remote_addr;
        proxy_set_header X-Frontend-Client-Port $remote_port;
        proxy_set_header X-Frontend-Server-Port $server_port;
        proxy_buffering off;
        proxy_read_timeout 30s;
    }
}
