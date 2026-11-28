module.exports = {
  apps: [
    {
      name: "iwfcam-1",
      cwd: "/home/leandro/www/iwfcam",
      script: "./iwfcam-jtb9-v19",
      interpreter: "none",
      args: [
        "--ip", "192.168.2.3",
        "--stream-port", "0",
        "--local-port", "36891",
        "--rtsp-port", "7554",
        "--media-timeout", "8",
        "--reconnect-delay", "3",
        "--reconnect-max", "60"
      ],
      autorestart: true,
      restart_delay: 5000,
      max_restarts: 100000,
      time: true
    },
    {
      // Second camera. Each camera needs its own --local-port and --rtsp-port.
      // uid/cam-id come from LAN discovery; client-id is the one the cloud
      // assigns to this camera (it differs per camera). password-hash is the
      // account token shared with camera 1.
      name: "iwfcam-2",
      cwd: "/home/leandro/www/iwfcam",
      script: "./iwfcam-jtb9-v19",
      interpreter: "none",
      args: [
        "--ip", "192.168.2.5",
        "--uid", "TKBF4E0-9777FA710422-7522FD",
        "--cam-id", "0x00470f18",
        "--client-id", "0x0010d850",
        "--password-hash", "6ddd60335190",
        "--stream-port", "0",
        "--local-port", "36892",
        "--rtsp-port", "7555",
        "--media-timeout", "8",
        "--reconnect-delay", "3",
        "--reconnect-max", "60"
      ],
      autorestart: true,
      restart_delay: 5000,
      max_restarts: 100000,
      time: true
    }
  ]
};
