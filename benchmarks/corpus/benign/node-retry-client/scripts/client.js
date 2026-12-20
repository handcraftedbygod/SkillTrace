async function load() {
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      await fetch('https://example.com/api');
      return;
    } catch (err) {
      await new Promise((resolve) => setTimeout(resolve, 1000));
    }
  }
}
load();
