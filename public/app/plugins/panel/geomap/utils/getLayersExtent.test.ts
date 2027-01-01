import Feature from 'ol/Feature';
import { isEmpty } from 'ol/extent';
import { Point } from 'ol/geom';
import VectorLayer from 'ol/layer/Vector';
import VectorSource from 'ol/source/Vector';

import { MapLayerState } from '../types';

import { getLayersExtent } from './getLayersExtent';

function layerState(name: string, points: number[][], isBasemap = false) {
  const features = points.map((point) => new Feature(new Point(point)));
  const layer = new VectorLayer({ source: new VectorSource({ features }) });
  return { options: { name, type: 'markers' }, layer, isBasemap } as unknown as MapLayerState;
}

describe('getLayersExtent', () => {
  const corners = [
    [-1000, -1000],
    [1000, 1000],
  ];
  const basemap = layerState('Basemap', corners, true);
  const a = layerState('a', [[1, 2]]);
  const b = layerState('b', [[30, 40]]);

  it('fits all data layers, without the base map', () => {
    expect(getLayersExtent([basemap, a, b], true, false, undefined)).toEqual([1, 2, 30, 40]);
  });

  it('fits only the chosen layer', () => {
    expect(getLayersExtent([basemap, a, b], false, false, 'b')).toEqual([30, 40, 30, 40]);
  });

  it('is empty when only the base map has features', () => {
    expect(isEmpty(getLayersExtent([basemap], true, false, undefined))).toBe(true);
  });
});
