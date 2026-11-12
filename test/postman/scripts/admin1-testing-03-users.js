pm.test('HTTP 200', () => pm.response.to.have.status(200));
pm.test('В списке есть admin1', () => {
  const body = pm.response.json();
  pm.expect(body).to.be.an('array');
  pm.expect(body.map((item) => item.username)).to.include('admin1');
});
