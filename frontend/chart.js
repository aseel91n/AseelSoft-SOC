function drawChart() {

    const canvas = document.getElementById("trafficChart");
    if (!canvas || !canvas.clientWidth) return;
    const ctx = canvas.getContext("2d");

    const width = canvas.clientWidth;
    const height = 240;
    const dpr = window.devicePixelRatio || 1;

    canvas.width = width * dpr;
    canvas.height = height * dpr;

    ctx.scale(dpr, dpr);

    const data = snapshot.buckets;
    const padding = 35;
    const chartWidth = width - padding * 2;
    const chartHeight = height - padding * 2;
    const max = Math.max(4, Math.ceil(Math.max(...data) / 4) * 4);

    ctx.font = "10px Inter, sans-serif";

    // Grid lines

    for (let i = 0; i <= 4; i++) {

        const y = padding + chartHeight * i / 4;

        ctx.strokeStyle = "#2c253e";
        ctx.beginPath();
        ctx.moveTo(padding, y);
        ctx.lineTo(width - padding, y);
        ctx.stroke();

        ctx.fillStyle = "#a29ab5";
        ctx.fillText(max - i * (max / 4), 5, y + 4);
    }

    const points = data.map((value, index) => ({
        x: padding + index * chartWidth / 23,
        y: padding + chartHeight -
            value / max * chartHeight
    }));

    // Gradient area

    const gradient = ctx.createLinearGradient(
        0, padding, 0, height - padding
    );

    gradient.addColorStop(0, "#8b5cf655");
    gradient.addColorStop(1, "#8b5cf600");

    ctx.beginPath();
    ctx.moveTo(points[0].x, height - padding);

    points.forEach(point => {
        ctx.lineTo(point.x, point.y);
    });

    ctx.lineTo(points[23].x, height - padding);
    ctx.closePath();

    ctx.fillStyle = gradient;
    ctx.fill();

    // Traffic line

    ctx.beginPath();

    points.forEach((point, index) => {
        if (index === 0) {
            ctx.moveTo(point.x, point.y);
        } else {
            ctx.lineTo(point.x, point.y);
        }
    });

    ctx.strokeStyle = "#a78bfa";
    ctx.lineWidth = 2.5;
    ctx.stroke();

    // Time labels

    ctx.fillStyle = "#a29ab5";
    ctx.textAlign = "center";

    [0, 6, 12, 18, 23].forEach(hour => {

        const x = padding + hour * chartWidth / 23;

        ctx.fillText(
            tick(hour),
            x,
            height - 10
        );
    });
}
