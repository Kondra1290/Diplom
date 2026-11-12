pm.test('HTTP 200', () => pm.response.to.have.status(200));
pm.test('Общий статус HEALTHY', () => {
  const body = pm.response.json();
  pm.expect(body.status ?? body.overallStatus).to.eql('HEALTHY');
});
