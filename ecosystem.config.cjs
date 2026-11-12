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
    }
  ]
};
